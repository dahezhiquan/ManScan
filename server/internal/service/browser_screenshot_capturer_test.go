package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strconv"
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

func TestIsBlankScreenshot(t *testing.T) {
	for _, test := range []struct {
		name       string
		background color.NRGBA
		mark       bool
		blank      bool
	}{
		{name: "white", background: color.NRGBA{255, 255, 255, 255}, blank: true},
		{name: "near white", background: color.NRGBA{252, 252, 252, 255}, blank: true},
		{name: "transparent", blank: true},
		{name: "small content", background: color.NRGBA{255, 255, 255, 255}, mark: true},
		{name: "colored page", background: color.NRGBA{170, 187, 204, 255}},
	} {
		t.Run(test.name, func(t *testing.T) {
			img := image.NewNRGBA(image.Rect(0, 0, 640, 480))
			draw.Draw(img, img.Bounds(), image.NewUniform(test.background), image.Point{}, draw.Src)
			if test.mark {
				img.SetNRGBA(639, 479, color.NRGBA{0, 0, 0, 255})
			}
			var data bytes.Buffer
			if err := png.Encode(&data, img); err != nil {
				t.Fatal(err)
			}
			blank, err := isBlankScreenshot(data.Bytes())
			if err != nil || blank != test.blank {
				t.Fatalf("blank=%v, err=%v; want blank=%v", blank, err, test.blank)
			}
		})
	}
	if _, err := isBlankScreenshot([]byte("invalid PNG")); err == nil {
		t.Fatal("invalid PNG accepted")
	}
}

func TestBrowserScreenshotCapturerRetries(t *testing.T) {
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("requires an installed Chrome browser")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	capturer, err := NewBrowserScreenshotCapturer(ctx, dto.CreateScanTaskRequest{UseInstalledChrome: true, PageTimeout: 10})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := capturer.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, test := range []struct {
		name         string
		mode         string
		failAttempts int64
		wantAttempts int64
		wantErr      error
	}{
		{name: "blank recovers", mode: "blank", failAttempts: 1, wantAttempts: 2},
		{name: "script recovers on third retry", mode: "script", failAttempts: 3, wantAttempts: 4},
		{name: "connection closed recovers", mode: "connection", failAttempts: 1, wantAttempts: 2},
		{name: "blank exhausts retries", mode: "blank", failAttempts: 4, wantAttempts: 4, wantErr: errScreenshotBlank},
		{name: "stylesheet exhausts retries", mode: "style", failAttempts: 4, wantAttempts: 4, wantErr: errScreenshotResourceLoad},
		{name: "intentional abort is ignored", mode: "abort", wantAttempts: 1},
		{name: "cancel stops retry", mode: "cancel", wantAttempts: 2, wantErr: context.Canceled},
	} {
		t.Run(test.name, func(t *testing.T) {
			captureCtx, cancelCapture := context.WithCancel(ctx)
			defer cancelCapture()
			var attempts atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/favicon.ico" {
					http.NotFound(w, r)
					return
				}
				if r.URL.Path == "/slow" {
					<-r.Context().Done()
					return
				}
				if r.URL.Path == "/resource" {
					attempt, err := strconv.ParseInt(r.URL.Query().Get("attempt"), 10, 64)
					if err != nil {
						t.Error(err)
						http.Error(w, "invalid attempt", http.StatusBadRequest)
						return
					}
					if attempt <= test.failAttempts {
						if test.mode == "connection" {
							connection, _, err := w.(http.Hijacker).Hijack()
							if err != nil {
								t.Error(err)
								return
							}
							if err := connection.Close(); err != nil {
								t.Error(err)
							}
							return
						}
						http.Error(w, "temporary resource failure", http.StatusServiceUnavailable)
						return
					}
					w.Header().Set("Content-Type", "application/javascript")
					w.WriteHeader(http.StatusOK)
					return
				}
				attempt := attempts.Add(1)
				w.Header().Set("Content-Type", "text/html")
				body := "<html><body>Screenshot fixture</body></html>"
				switch test.mode {
				case "blank":
					if attempt <= test.failAttempts {
						body = "<html><body></body></html>"
					}
				case "script", "connection":
					body = fmt.Sprintf("<html><body>Visible fixture<script src='/resource?attempt=%d'></script></body></html>", attempt)
				case "style":
					body = fmt.Sprintf("<html><head><link rel='stylesheet' href='/resource?attempt=%d'></head><body>Visible fixture</body></html>", attempt)
				case "abort":
					body = "<html><body>Visible fixture<script>const c = new AbortController(); fetch('/slow', {signal:c.signal}).catch(() => {}); setTimeout(() => c.abort(), 50);</script></body></html>"
				case "cancel":
					body = "<html><body></body></html>"
					if attempt == 2 {
						cancelCapture()
					}
				}
				if _, err := w.Write([]byte(body)); err != nil && captureCtx.Err() == nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			data, err := capturer.Capture(captureCtx, server.URL)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error=%v; want %v", err, test.wantErr)
			}
			if attempts.Load() != test.wantAttempts {
				t.Fatalf("attempts=%d; want %d", attempts.Load(), test.wantAttempts)
			}
			if test.wantErr != nil {
				if len(data) != 0 {
					t.Fatal("failed capture returned image data")
				}
			} else if blank, err := isBlankScreenshot(data); err != nil || blank {
				t.Fatalf("successful capture is invalid or blank: %v", err)
			}
		})
	}
}
