package service

import (
	"context"
	"errors"
	"fmt"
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
func (c *browserScreenshotCapturer) Capture(ctx context.Context, target string) (image []byte, resultErr error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return nil, fmt.Errorf("截图目标必须是 HTTP/HTTPS URL")
	}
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
	if err := page.Navigate(target); err != nil {
		return nil, err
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
	return page.Screenshot(true, &proto.PageCaptureScreenshot{Format: proto.PageCaptureScreenshotFormatPng})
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
