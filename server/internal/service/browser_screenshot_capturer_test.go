package service

import (
	"bytes"
	"context"
	"image/png"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"github.com/go-rod/rod/lib/launcher"
)

func TestBrowserScreenshotCapturerReturnsPNGBytes(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("requires an installed Chrome browser")
	}
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Screenshot-Test") != "memory" {
			t.Errorf("custom header missing")
		}
		requests.Add(1)
		w.Header().Set("Content-Type", "text/html")
		if _, err := w.Write([]byte("<html><body style='height:1400px;background:#aabbcc'>Screenshot fixture</body></html>")); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	capturer, err := NewBrowserScreenshotCapturer(ctx, dto.CreateScanTaskRequest{UseInstalledChrome: true, PageTimeout: 10, CustomHeaders: []string{"X-Screenshot-Test: memory"}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := capturer.Close(); err != nil {
			t.Error(err)
		}
	}()
	image, err := capturer.Capture(ctx, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(image))
	if err != nil || cfg.Width != 1920 || cfg.Height < 1400 {
		t.Fatalf("invalid full-page PNG: config=%+v err=%v", cfg, err)
	}
	if requests.Load() == 0 {
		t.Fatal("page not requested")
	}
	cancelled, cancelCapture := context.WithCancel(ctx)
	cancelCapture()
	if _, err := capturer.Capture(cancelled, server.URL); err == nil {
		t.Fatal("cancelled capture succeeded")
	}
	if _, err := capturer.Capture(ctx, "file:///example.test"); err == nil {
		t.Fatal("non-HTTP target accepted")
	}
}
