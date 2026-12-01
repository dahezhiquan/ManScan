package service

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// notificationExitIP reports the IPv4 address seen by the first available fixed public service.
func notificationExitIP(ctx context.Context) string {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	return lookupNotificationExitIP(ctx, client)
}

func lookupNotificationExitIP(ctx context.Context, client *http.Client) string {
	for _, endpoint := range []string{"https://api.ipify.org/", "https://checkip.amazonaws.com/"} {
		if ctx.Err() != nil {
			break
		}
		if ip := requestNotificationExitIP(ctx, client, endpoint); ip != "" {
			return ip
		}
	}
	return "获取失败"
}

func requestNotificationExitIP(ctx context.Context, client *http.Client, endpoint string) (exitIP string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			exitIP = ""
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65))
	if err != nil || len(body) > 64 {
		return ""
	}
	ip := net.ParseIP(strings.TrimSpace(string(body)))
	if ip == nil || ip.To4() == nil || !publicFeishuIP(ip) {
		return ""
	}
	return ip.String()
}
