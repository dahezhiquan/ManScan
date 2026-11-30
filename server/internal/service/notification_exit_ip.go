package service

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// notificationExitIP reports the IPv4 address seen by the fixed public service.
func notificationExitIP(ctx context.Context) string {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer transport.CloseIdleConnections()
	return lookupNotificationExitIP(ctx, client)
}

func lookupNotificationExitIP(ctx context.Context, client *http.Client) string {
	const unavailable = "获取失败"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org/", nil)
	if err != nil {
		return unavailable
	}
	resp, err := client.Do(req)
	if err != nil {
		return unavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return unavailable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65))
	if err != nil || len(body) > 64 {
		return unavailable
	}
	ip := net.ParseIP(strings.TrimSpace(string(body)))
	if ip == nil || ip.To4() == nil || !publicFeishuIP(ip) {
		return unavailable
	}
	return ip.String()
}
