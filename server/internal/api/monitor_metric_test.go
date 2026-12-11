package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"ManScan/server/internal/handler"
	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/logx"
	"ManScan/server/internal/service"

	"github.com/gin-gonic/gin"
)

type monitorTestService struct {
	calls   int
	fail    bool
	invalid bool
}

func (s *monitorTestService) History(context.Context, dto.MonitorHistoryQuery) (*dto.MonitorHistoryResponse, error) {
	s.calls++
	if s.invalid {
		return nil, service.ErrMonitorHistoryParams
	}
	if s.fail {
		return nil, errors.New("private database detail")
	}
	return &dto.MonitorHistoryResponse{InstanceID: "test-instance", Items: []json.RawMessage{}}, nil
}

func TestMonitorHistoryRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &monitorTestService{}
	router := NewRouter(logx.New(), noopAuthHandler{}, documentTestAuthService{}, noopTemplateHandler{}, noopScanTaskHandler{}, noopVulnerabilityHandler{}, noopAssetDomainHandler{}, noopAssetHostHandler{}, noopAssetConfigCenterHandler{}, noopThirdPartyAPIKeyHandler{}, noopSettingHandler{}, noopDashboardHandler{}, noopVulnerabilityIntelligenceHandler{}, nil, nil, nil, nil, handler.NewMonitorMetricHandler(svc))
	assertRouteRegistered(t, router.Routes(), "GET", "/api/v1/monitor/metrics/history")
	for _, test := range []struct {
		query, token  string
		fail, invalid bool
		status, code  int
	}{
		{"", "", false, false, 401, 40101},
		{"", "invalid-token", false, false, 401, 40101},
		{"?limit=2", "test-token", false, false, 200, 0},
		{"?limit=101", "test-token", false, false, 400, 40001},
		{"?limit=-1", "test-token", false, false, 400, 40001},
		{"?limit=0", "test-token", false, false, 400, 40001},
		{"?limit=00", "test-token", false, false, 400, 40001},
		{"?limit=invalid", "test-token", false, false, 400, 40001},
		{"", "test-token", false, true, 400, 40001},
		{"", "test-token", true, false, 503, 50301},
	} {
		svc.fail, svc.invalid = test.fail, test.invalid
		previous := svc.calls
		req := httptest.NewRequest(http.MethodGet, "/api/v1/monitor/metrics/history"+test.query, nil)
		if test.token != "" {
			req.Header.Set("Authorization", "Bearer "+test.token)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var result struct {
			Code    int                         `json:"code"`
			Message string                      `json:"message"`
			Data    *dto.MonitorHistoryResponse `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if w.Code != test.status || result.Code != test.code {
			t.Fatalf("query=%s response=%s", test.query, w.Body.String())
		}
		if (test.status == 401 || (test.status == 400 && !test.invalid)) && svc.calls != previous {
			t.Fatal("invalid request reached service")
		}
		if test.status != 401 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing cache control")
		}
		if test.status == 200 && (result.Data == nil || result.Data.Items == nil) {
			t.Fatal("missing empty history array")
		}
		if test.fail && result.Message != "获取监控历史失败，请稍后重试" {
			t.Fatal("private error exposed")
		}
	}
}

func (s *monitorTestService) List(context.Context) (*dto.MonitorMetricsResponse, error) {
	s.calls++
	if s.fail {
		return nil, errors.New("private path and system detail")
	}
	return &dto.MonitorMetricsResponse{CollectedAt: time.Now().UTC(), Items: []dto.MonitorMetric{{Key: "host_memory", Status: "unavailable"}}}, nil
}

func TestMonitorMetricRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &monitorTestService{}
	router := NewRouter(logx.New(), noopAuthHandler{}, documentTestAuthService{}, noopTemplateHandler{}, noopScanTaskHandler{}, noopVulnerabilityHandler{}, noopAssetDomainHandler{}, noopAssetHostHandler{}, noopAssetConfigCenterHandler{}, noopThirdPartyAPIKeyHandler{}, noopSettingHandler{}, noopDashboardHandler{}, noopVulnerabilityIntelligenceHandler{}, nil, nil, nil, nil, handler.NewMonitorMetricHandler(svc))
	assertRouteRegistered(t, router.Routes(), "GET", "/api/v1/monitor/metrics")
	for _, test := range []struct {
		token        string
		fail         bool
		status, code int
	}{
		{"", false, 401, 40101}, {"invalid-token", false, 401, 40101},
		{"test-token", false, 200, 0}, {"test-token", true, 503, 50301},
	} {
		svc.fail = test.fail
		previous := svc.calls
		req := httptest.NewRequest(http.MethodGet, "/api/v1/monitor/metrics", nil)
		if test.token != "" {
			req.Header.Set("Authorization", "Bearer "+test.token)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		var response struct {
			Code    int                         `json:"code"`
			Message string                      `json:"message"`
			Data    *dto.MonitorMetricsResponse `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if w.Code != test.status || response.Code != test.code {
			t.Fatalf("response=%s", w.Body.String())
		}
		if test.status == 401 && svc.calls != previous {
			t.Fatal("unauthorized collection")
		}
		if test.status != 401 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing cache control")
		}
		if test.status == 200 && (response.Data == nil || len(response.Data.Items) != 1) {
			t.Fatal("missing metric list")
		}
		if test.fail && response.Message != "获取监控指标失败，请稍后重试" {
			t.Fatal("internal error leaked")
		}
	}
}
