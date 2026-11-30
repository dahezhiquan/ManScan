package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNotificationExitIP(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		status           int
		fail             bool
	}{
		{"valid", "192.0.2.42\n", "192.0.2.42", 200, false},
		{"private", "10.23.4.5", "获取失败", 200, false},
		{"invalid", "not an ip", "获取失败", 200, false},
		{"oversized", strings.Repeat("1", 65), "获取失败", 200, false},
		{"redirect", "192.0.2.42", "获取失败", 302, false},
		{"network error", "", "获取失败", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: notificationRoundTripper(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != "https://api.ipify.org/" {
					t.Fatalf("unexpected URL: %s", r.URL)
				}
				if tc.fail {
					return nil, errors.New("unavailable")
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body)), Header: make(http.Header), Request: r}, nil
			})}
			if got := lookupNotificationExitIP(context.Background(), client); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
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
