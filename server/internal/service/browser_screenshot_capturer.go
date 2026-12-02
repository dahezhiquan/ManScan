package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"net/url"
	"strings"
	"time"

	"ManScan/pkg/protocols/headless/engine"
	"ManScan/pkg/types"
	"ManScan/server/internal/model/dto"
	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/launcher/flags"
	"github.com/go-rod/rod/lib/proto"
)

const screenshotMaxRetries = 3

var (
	errScreenshotBlank        = errors.New("页面截图为空白")
	errScreenshotResourceLoad = errors.New("页面资源加载失败")
)

// ScreenshotCapturer returns image bytes without writing screenshot files.
type ScreenshotCapturer interface {
	Capture(ctx context.Context, target string) ([]byte, error)
	Close() error
}

type browserScreenshotCapturer struct {
	browser  *rod.Browser
	launcher *launcher.Launcher
	remote   bool
	timeout  time.Duration
	headers  []string
}

// NewBrowserScreenshotCapturer connects to a browser for memory-only image capture.
func NewBrowserScreenshotCapturer(ctx context.Context, request dto.CreateScanTaskRequest) (ScreenshotCapturer, error) {
	capturer := &browserScreenshotCapturer{timeout: time.Duration(defaultInt(request.PageTimeout, 20)) * time.Second, remote: strings.TrimSpace(request.CDPEndpoint) != ""}
	controlURL := strings.TrimSpace(request.CDPEndpoint)
	if !capturer.remote {
		l := launcher.New().Context(ctx).Leakless(false).Headless(!request.ShowBrowser).
			Set("disable-crash-reporter").Set("disable-gpu").Set("disable-notifications").
			Set("hide-scrollbars").Set("mute-audio").Set("incognito").Set("window-size", "1920,1080")
		if engine.MustDisableSandbox() {
			l.NoSandbox(true)
		}
		if request.UseInstalledChrome {
			path, ok := launcher.LookPath()
			if !ok {
				return nil, errors.New("未找到已安装的 Chrome 浏览器")
			}
			l.Bin(path)
		}
		if proxy := firstCleanString(request.Proxy); proxy != "" {
			l.Proxy(proxy)
		}
		options := &types.Options{HeadlessOptionalArguments: request.HeadlessOptionalArguments}
		for key, value := range options.ParseHeadlessOptionalArguments() {
			l.Set(flags.Flag(key), value)
		}
		capturer.launcher = l
		var err error
		controlURL, err = l.Launch()
		if err != nil {
			if l.PID() != 0 {
				l.Kill()
				l.Cleanup()
			}
			return nil, err
		}
	}
	browser := rod.New().Context(ctx).ControlURL(controlURL)
	if err := browser.Connect(); err != nil {
		if capturer.launcher != nil {
			capturer.launcher.Kill()
			capturer.launcher.Cleanup()
		}
		return nil, err
	}
	capturer.browser = browser
	if err := browser.IgnoreCertErrors(true); err != nil {
		return nil, errors.Join(err, capturer.Close())
	}
	for _, header := range cleanStringSlice(request.CustomHeaders) {
		key, value, ok := strings.Cut(header, ":")
		if ok && strings.TrimSpace(key) != "" {
			capturer.headers = append(capturer.headers, strings.TrimSpace(key), strings.TrimSpace(value))
		}
	}
	return capturer, nil
}

// Capture renders a target in an isolated browser context and returns PNG bytes.
func (c *browserScreenshotCapturer) Capture(ctx context.Context, target string) ([]byte, error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("截图目标必须是 HTTP/HTTPS URL")
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		image, err := c.captureAttempt(ctx, target)
		if err == nil {
			return image, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !errors.Is(err, errScreenshotBlank) && !errors.Is(err, errScreenshotResourceLoad) && !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		if attempt == screenshotMaxRetries {
			return nil, fmt.Errorf("截图采集失败（已重试 %d 次）: %w", screenshotMaxRetries, err)
		}
	}
}

// Each retry uses a fresh context so failed resources and page state cannot be cached.
func (c *browserScreenshotCapturer) captureAttempt(ctx context.Context, target string) (image []byte, resultErr error) {
	pageCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	instance, err := c.browser.Context(pageCtx).Incognito()
	if err != nil {
		return nil, err
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanupCancel()
		resultErr = errors.Join(resultErr, instance.Context(cleanupCtx).Close())
	}()
	page, err := instance.Page(proto.TargetCreateTarget{URL: "about:blank"})
	if err != nil {
		return nil, err
	}
	if err := page.SetViewport(&proto.EmulationSetDeviceMetricsOverride{Width: 1920, Height: 1080, DeviceScaleFactor: 1}); err != nil {
		return nil, err
	}
	if len(c.headers) > 0 {
		if _, err := page.SetExtraHeaders(c.headers); err != nil {
			return nil, err
		}
	}
	if err := (proto.NetworkEnable{}).Call(page); err != nil {
		return nil, err
	}
	stopWatching := watchScreenshotResourceFailures(page)
	defer func() { resultErr = errors.Join(resultErr, stopWatching()) }()
	if err := page.Navigate(target); err != nil {
		return nil, fmt.Errorf("%w: %w", errScreenshotResourceLoad, err)
	}
	if err := page.WaitLoad(); err != nil {
		return nil, err
	}
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-pageCtx.Done():
		return nil, pageCtx.Err()
	case <-timer.C:
	}
	image, err = page.Screenshot(true, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
	if err != nil {
		return nil, err
	}
	blank, err := isBlankScreenshot(image)
	if err != nil {
		return nil, err
	}
	if blank {
		return nil, errScreenshotBlank
	}
	return image, nil
}

// The watcher is stopped before closing the page to exclude our own cancellation events.
// Only resource type and failure reason are retained; URLs may contain credentials.
func watchScreenshotResourceFailures(page *rod.Page) func() error {
	ctx, cancel := context.WithCancel(page.GetContext())
	var firstFailure string
	var failures int
	type requestState struct {
		resourceType proto.NetworkResourceType
		status       int
		reported     bool
	}
	requests := make(map[proto.NetworkRequestID]*requestState)
	record := func(resourceType proto.NetworkResourceType, reason string) {
		if !isScreenshotResource(resourceType) {
			return
		}
		failures++
		if firstFailure == "" {
			firstFailure = fmt.Sprintf("%s: %s", resourceType, reason)
		}
	}
	recordHTTP := func(id proto.NetworkRequestID, resourceType proto.NetworkResourceType, status int) {
		request := requests[id]
		if request == nil {
			request = &requestState{}
			requests[id] = request
		}
		if resourceType != "" {
			request.resourceType = resourceType
		}
		if status != 0 {
			request.status = status
		}
		if !request.reported && request.status >= 400 && isScreenshotResource(request.resourceType) {
			record(request.resourceType, fmt.Sprintf("HTTP %d", request.status))
			request.reported = true
		}
	}
	wait := page.Context(ctx).EachEvent(func(event *proto.NetworkLoadingFailed) {
		// Redirects and applications can intentionally abort obsolete requests.
		if !event.Canceled && event.ErrorText != "net::ERR_ABORTED" {
			record(event.Type, event.ErrorText)
		}
	}, func(event *proto.NetworkRequestWillBeSent) {
		recordHTTP(event.RequestID, event.Type, 0)
	}, func(event *proto.NetworkResponseReceived) {
		recordHTTP(event.RequestID, event.Type, event.Response.Status)
	}, func(event *proto.NetworkResponseReceivedExtraInfo) {
		// Chrome can abort a failed stylesheet before responseReceived is emitted.
		// ExtraInfo may arrive before the event carrying the resource type.
		recordHTTP(event.RequestID, "", event.StatusCode)
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		wait()
	}()
	return func() error {
		cancel()
		<-done
		if failures == 0 {
			return nil
		}
		return fmt.Errorf("%w（%d 个失败事件，首个为 %s）", errScreenshotResourceLoad, failures, firstFailure)
	}
}

func isScreenshotResource(resourceType proto.NetworkResourceType) bool {
	switch resourceType {
	case proto.NetworkResourceTypeDocument, proto.NetworkResourceTypeScript, proto.NetworkResourceTypeStylesheet,
		proto.NetworkResourceTypeImage, proto.NetworkResourceTypeFont, proto.NetworkResourceTypeXHR, proto.NetworkResourceTypeFetch:
		return true
	default:
		return false
	}
}

// Inspect every pixel so a mostly white page with small visible content is retained.
func isBlankScreenshot(data []byte) (bool, error) {
	image, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return false, fmt.Errorf("解码页面截图失败: %w", err)
	}
	bounds := image.Bounds()
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			r, g, b, a := image.At(x, y).RGBA()
			// RGBA is premultiplied; composite transparency onto a white background.
			if (r+0xffff-a)>>8 < 250 || (g+0xffff-a)>>8 < 250 || (b+0xffff-a)>>8 < 250 {
				return false, nil
			}
		}
	}
	return true, nil
}

// Close releases the locally owned browser; externally supplied CDP browsers remain open.
func (c *browserScreenshotCapturer) Close() error {
	if c.remote {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := c.browser.Context(ctx).Close()
	if c.launcher != nil {
		c.launcher.Kill()
		c.launcher.Cleanup()
	}
	return err
}
