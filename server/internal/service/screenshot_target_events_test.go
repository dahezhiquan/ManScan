package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/scanruntime"
)

func TestScreenshotTargetResultEvents(t *testing.T) {
	for _, tc := range []struct {
		name, eventType, level, message string
		captureErr, storeErr, initErr   error
		wantSuccess                     int
	}{
		{name: "success after persistence", eventType: scanruntime.ScreenshotTargetSucceeded, level: "info", message: "已保存到数据库", wantSuccess: 1},
		{name: "blank", captureErr: errScreenshotBlank, eventType: scanruntime.ScreenshotTargetFailed, level: "error", message: "页面截图为空白"},
		{name: "resource failure", captureErr: errScreenshotResourceLoad, eventType: scanruntime.ScreenshotTargetFailed, level: "error", message: "页面资源加载失败"},
		{name: "timeout", captureErr: context.DeadlineExceeded, eventType: scanruntime.ScreenshotTargetFailed, level: "error", message: "采集超时"},
		{name: "storage failure", storeErr: errors.New("private-database-diagnostic"), eventType: scanruntime.ScreenshotTargetFailed, level: "error", message: "截图入库失败"},
		{name: "browser startup failure", initErr: errors.New("private-browser-diagnostic"), eventType: scanruntime.ScreenshotTargetFailed, level: "error", message: "浏览器初始化失败"},
		{name: "cancelled", captureErr: context.Canceled, eventType: scanruntime.ScreenshotTargetSkipped, level: "info", message: "任务取消或暂停"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, err := scanruntime.NewState(1, "screenshot-events", "fixture", 1, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer state.Close()
			repo := &assetDomainScreenshotRepositoryStub{createErr: tc.storeErr}
			capturer := &screenshotCapturerStub{capture: func(context.Context, string) ([]byte, error) {
				return testScreenshotPNG(), tc.captureErr
			}}
			svc := &scanTaskService{screenshotRepository: repo, screenshotCapturerFactory: func(context.Context, dto.CreateScanTaskRequest) (ScreenshotCapturer, error) {
				return capturer, tc.initErr
			}}
			count, failed, captureErr := svc.runAssetDomainScreenshotCapture(context.Background(), dto.CreateScanTaskRequest{}, []assetDomainFingerprintTarget{{Input: "https://app.example.test", Domain: "app.example.test:443"}}, state, nil)
			if count != tc.wantSuccess || failed != 1-tc.wantSuccess || (captureErr == nil) != (tc.wantSuccess == 1) {
				t.Fatalf("success=%d failed=%d err=%v", count, failed, captureErr)
			}
			events := scanruntime.FilterFrontendLogEvents(state.EventsSince(0, 100).Events)
			if len(events) != 2 {
				t.Fatalf("expected start and outcome, got %+v", events)
			}
			outcome := events[1]
			if outcome.Type != tc.eventType || outcome.Level != tc.level || !strings.Contains(outcome.Message, tc.message) || !strings.Contains(outcome.Message, "app.example.test:443") {
				t.Fatalf("unexpected outcome: %+v", outcome)
			}
			if strings.Contains(outcome.Message, "private-") {
				t.Fatal("raw diagnostic exposed to frontend")
			}
			if len(repo.created) != tc.wantSuccess {
				t.Fatalf("stored images=%d", len(repo.created))
			}
			if progress := state.SnapshotProgress(); progress.Matched != 0 || progress.Errors != 0 {
				t.Fatalf("screenshot outcome changed scanner statistics: %+v", progress)
			}
		})
	}
}

func TestScreenshotTargetEventsAreEmittedBeforeStageFinishes(t *testing.T) {
	state, err := scanruntime.NewState(2, "screenshot-live", "fixture", 2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	var captures int
	capturer := &screenshotCapturerStub{capture: func(context.Context, string) ([]byte, error) {
		captures++
		if captures == 2 {
			events := state.EventsSince(0, 100).Events
			if len(events) != 2 || events[1].Type != scanruntime.ScreenshotTargetSucceeded {
				t.Errorf("first result not published before next capture: %+v", events)
			}
			return nil, errScreenshotBlank
		}
		return testScreenshotPNG(), nil
	}}
	svc := &scanTaskService{screenshotRepository: &assetDomainScreenshotRepositoryStub{}, screenshotCapturerFactory: func(context.Context, dto.CreateScanTaskRequest) (ScreenshotCapturer, error) {
		return capturer, nil
	}}
	succeeded, failed, err := svc.runAssetDomainScreenshotCapture(context.Background(), dto.CreateScanTaskRequest{HeadlessBulkSize: 1}, []assetDomainFingerprintTarget{{Input: "https://first.example.test"}, {Input: "https://second.example.test"}}, state, nil)
	if succeeded != 1 || failed != 1 || !errors.Is(err, errScreenshotBlank) {
		t.Fatalf("success=%d failed=%d err=%v", succeeded, failed, err)
	}
}
