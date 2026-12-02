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
				image, captureErr := capturer.Capture(captureCtx, target.Input)
				if captureErr == nil {
					captureErr = s.saveScreenshot(captureCtx, target, image, time.Now())
				}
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
