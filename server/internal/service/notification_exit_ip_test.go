package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNotificationExitIP(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
		fail             bool
	}{
		{"valid", "192.0.2.42\n", "192.0.2.42", 200, false},
		{"private", "10.23.4.5", "获取失败", 200, false},
		{"ipv6", "2001:db8::42", "获取失败", 200, false},
		{"invalid", "not an ip", "获取失败", 200, false},
		{"oversized", strings.Repeat("1", 65), "获取失败", 200, false},
		{"redirect", "192.0.2.42", "获取失败", 302, false},
		{"server error", "192.0.2.42", "获取失败", 503, false},
		{"network error", "", "获取失败", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			endpoints := []string{"https://api.ipify.org/", "https://checkip.amazonaws.com/"}
			calls := 0
			client := &http.Client{Transport: notificationRoundTripper(func(r *http.Request) (*http.Response, error) {
				if calls >= len(endpoints) || r.URL.String() != endpoints[calls] {
					t.Fatalf("unexpected URL: %s", r.URL)
				}
				calls++
				if tc.fail {
					return nil, errors.New("unavailable")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header), Request: r}, nil
			})}
			if got := lookupNotificationExitIP(context.Background(), client); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			wantCalls := 2
			if tc.want != "获取失败" {
				wantCalls = 1
			}
			if calls != wantCalls {
				t.Fatalf("got %d requests, want %d", calls, wantCalls)
			}
		})
	}
}

func TestNotificationExitIPFallback(t *testing.T) {
	for _, failure := range []string{"timeout", "network error", "redirect", "invalid", "read error", "close error"} {
		t.Run(failure, func(t *testing.T) {
			calls := 0
			var primaryBody *notificationExitIPTestBody
			client := &http.Client{Timeout: 50 * time.Millisecond, Transport: notificationRoundTripper(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					if r.URL.String() != "https://api.ipify.org/" {
						t.Fatalf("unexpected primary URL: %s", r.URL)
					}
					primaryBody = &notificationExitIPTestBody{Reader: strings.NewReader("192.0.2.42")}
					response := &http.Response{StatusCode: http.StatusOK, Body: primaryBody, Header: make(http.Header), Request: r}
					switch failure {
					case "timeout":
						primaryBody = nil
						<-r.Context().Done()
						return nil, r.Context().Err()
					case "network error":
						primaryBody = nil
						return nil, errors.New("unavailable")
					case "redirect":
						response.StatusCode = http.StatusFound
					case "invalid":
						primaryBody.Reader = strings.NewReader("not an ip")
					case "read error":
						primaryBody.readErr = io.ErrUnexpectedEOF
					case "close error":
						primaryBody.closeErr = errors.New("close failed")
					}
					return response, nil
				}
				if calls != 2 || r.URL.String() != "https://checkip.amazonaws.com/" {
					t.Fatalf("unexpected fallback URL: %s", r.URL)
				}
				if primaryBody != nil && !primaryBody.closed {
					t.Fatal("primary response body was not closed before fallback")
				}
				if err := r.Context().Err(); err != nil {
					t.Fatalf("fallback inherited expired request context: %v", err)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("198.51.100.42\n")), Header: make(http.Header), Request: r}, nil
			})}
			if got := lookupNotificationExitIP(context.Background(), client); got != "198.51.100.42" {
				t.Fatalf("got %q, want fallback IP", got)
			}
			if calls != 2 {
				t.Fatalf("got %d requests, want 2", calls)
			}
		})
	}
}

func TestNotificationExitIPCanceled(t *testing.T) {
	for _, cancelBeforeRequest := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		if cancelBeforeRequest {
			cancel()
		}
		calls := 0
		client := &http.Client{Transport: notificationRoundTripper(func(r *http.Request) (*http.Response, error) {
			calls++
			cancel()
			return nil, ctx.Err()
		})}
		got := lookupNotificationExitIP(ctx, client)
		cancel()
		wantCalls := 1
		if cancelBeforeRequest {
			wantCalls = 0
		}
		if got != "获取失败" || calls != wantCalls {
			t.Fatalf("canceled lookup got %q after %d requests, want failure after %d requests", got, calls, wantCalls)
		}
	}
}

type notificationExitIPTestBody struct {
	io.Reader
	readErr  error
	closeErr error
	closed   bool
}

func (b *notificationExitIPTestBody) Read(p []byte) (int, error) {
	if b.readErr != nil {
		return 0, b.readErr
	}
	return b.Reader.Read(p)
}

func (b *notificationExitIPTestBody) Close() error {
	b.closed = true
	return b.closeErr
}

func TestScanNotificationExitIPCard(t *testing.T) {
	svc, _, sender := newNotificationTestService(t)
	item, err := svc.Create(context.Background(), notificationTestRequest(true))
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Test(context.Background(), item.ID, "tester"); err != nil {
		t.Fatal(err)
	}
	if payload := string(sender.payloads[len(sender.payloads)-1]); !strings.Contains(payload, "出口 IP") || !strings.Contains(payload, "192.0.2.42") {
		t.Fatalf("missing exit IP in notification: %s", payload)
	}
}
