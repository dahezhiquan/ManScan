package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/scanruntime"
	"ManScan/server/internal/repository"
)

const (
	maxAssetDomainScreenshotSize      = 20 << 20
	maxAssetDomainScreenshotPageBytes = 64 << 20
)

var (
	ErrAssetDomainScreenshotTooLarge     = errors.New("域名资产截图过大")
	ErrAssetDomainScreenshotPageTooLarge = errors.New("域名资产截图分页数据过大")
	ErrUnsupportedAssetDomainScreenshot  = errors.New("域名资产截图格式不受支持")
)

func isSupportedScreenshotContentType(contentType string) bool {
	switch contentType {
	case "image/png", "image/jpeg", "image/webp":
		return true
	}
	return false
}

func validateStoredScreenshot(record repository.AssetDomainScreenshotRecord) error {
	if record.ImageSize < 0 || record.ImageSize > maxAssetDomainScreenshotSize || len(record.ImageBase64) > base64.StdEncoding.EncodedLen(maxAssetDomainScreenshotSize) {
		return ErrAssetDomainScreenshotTooLarge
	}
	if record.ImageBase64 == "" || !isSupportedScreenshotContentType(record.ContentType) {
		return ErrUnsupportedAssetDomainScreenshot
	}
	return nil
}

func (s *scanTaskService) saveScreenshot(ctx context.Context, target assetDomainFingerprintTarget, image []byte, capturedAt time.Time) error {
	if s.screenshotRepository == nil {
		return errors.New("截图存储未配置")
	}
	domain, err := normalizeAssetDomainScreenshotDomain(firstNonEmpty(target.Domain, target.Input))
	if err != nil {
		return err
	}
	if len(image) > maxAssetDomainScreenshotSize {
		return ErrAssetDomainScreenshotTooLarge
	}
	contentType := http.DetectContentType(image)
	if !isSupportedScreenshotContentType(contentType) {
		return ErrUnsupportedAssetDomainScreenshot
	}
	return s.screenshotRepository.Create(ctx, &entity.AssetDomainScreenshot{
		Domain: domain, CapturedAt: capturedAt, ContentType: contentType,
		ImageSize: int64(len(image)), ImageBase64: base64.StdEncoding.EncodeToString(image),
	})
}

func (s *scanTaskService) runAssetDomainScreenshotCapture(ctx context.Context, request dto.CreateScanTaskRequest, fingerprintTargets []assetDomainFingerprintTarget, state *scanruntime.State, runtime *scanTaskRuntime) (succeeded int, failed int, resultErr error) {
	targets := uniqueAssetDomainScreenshotTargets(fingerprintTargets)
	if len(targets) == 0 {
		if state != nil {
			state.Append("info", "asset_domain_screenshot_skipped", "扫描前页面截图采集已跳过：没有 HTTP 存活目标")
		}
		return 0, 0, nil
	}
	if state != nil {
		state.Append("info", "asset_domain_screenshot_started", fmt.Sprintf("开始扫描前页面截图采集，共 %d 个 HTTP 存活目标", len(targets)))
	}
	captureCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if runtime != nil {
		if runtime.IsPauseRequested() {
			return 0, len(targets), errScanTaskPausedBeforeProcess
		}
		if !runtime.AttachInterrupt(cancel) {
			return 0, len(targets), context.Canceled
		}
		defer runtime.ClearInterrupt()
		if !runtime.AttachTerminator(cancel) {
			return 0, len(targets), context.Canceled
		}
		defer runtime.ClearTerminator()
	}
	factory := s.screenshotCapturerFactory
	if factory == nil {
		factory = NewBrowserScreenshotCapturer
	}
	capturer, err := factory(captureCtx, request)
	if err != nil {
		for _, target := range targets {
			appendScreenshotTargetResult(state, target, "浏览器初始化", err)
		}
		return 0, len(targets), err
	}
	defer func() { resultErr = errors.Join(resultErr, capturer.Close()) }()
	concurrency := min(defaultInt(request.HeadlessBulkSize, 10), len(targets))
	jobs := make(chan assetDomainFingerprintTarget)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				stage := "页面截图"
				image, captureErr := capturer.Capture(captureCtx, target.Input)
				if captureErr == nil {
					stage = "截图入库"
					captureErr = s.saveScreenshot(captureCtx, target, image, time.Now())
				}
				appendScreenshotTargetResult(state, target, stage, captureErr)
				mu.Lock()
				if captureErr == nil {
					succeeded++
				} else {
					resultErr = errors.Join(resultErr, fmt.Errorf("目标 %s 截图采集或入库失败: %w", target.Input, captureErr))
				}
				mu.Unlock()
			}
		}()
	}
enqueue:
	for _, target := range targets {
		select {
		case <-captureCtx.Done():
			break enqueue
		case jobs <- target:
		}
	}
	close(jobs)
	wg.Wait()
	failed = len(targets) - succeeded
	if err := captureCtx.Err(); err != nil {
		resultErr = errors.Join(resultErr, err)
	}
	return succeeded, failed, resultErr
}

// Emit only final per-target outcomes; success requires both capture and persistence.
func appendScreenshotTargetResult(state *scanruntime.State, target assetDomainFingerprintTarget, stage string, err error) {
	if state == nil {
		return
	}
	domain, domainErr := normalizeAssetDomainScreenshotDomain(firstNonEmpty(target.Domain, target.Input))
	if domainErr != nil {
		domain = "无效域名目标"
	}
	if err == nil {
		state.Append("info", scanruntime.ScreenshotTargetSucceeded, fmt.Sprintf("域名 %s 截图获取成功，已保存到数据库", domain))
		return
	}
	if errors.Is(err, context.Canceled) {
		state.Append("info", scanruntime.ScreenshotTargetSkipped, fmt.Sprintf("域名 %s 截图采集已中止（任务取消或暂停）", domain))
		return
	}
	// Keep raw browser/database errors in server diagnostics, not frontend-visible logs.
	reason := "请查看服务端日志"
	switch {
	case errors.Is(err, errScreenshotResourceLoad):
		reason = "页面资源加载失败"
	case errors.Is(err, errScreenshotBlank):
		reason = "页面截图为空白"
	case errors.Is(err, context.DeadlineExceeded):
		reason = "采集超时"
	case errors.Is(err, ErrAssetDomainScreenshotTooLarge):
		reason = "截图超过大小限制"
	case errors.Is(err, ErrUnsupportedAssetDomainScreenshot):
		reason = "截图格式不受支持"
	}
	state.Append("error", scanruntime.ScreenshotTargetFailed, fmt.Sprintf("域名 %s 截图获取失败：%s失败，%s", domain, stage, reason))
}
