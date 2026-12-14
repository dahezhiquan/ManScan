package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func (noopScanTaskHandler) ExportReport(*gin.Context)   {}
func (noopScanTaskHandler) ListReports(*gin.Context)    {}
func (noopScanTaskHandler) GetReport(*gin.Context)      {}
func (noopScanTaskHandler) DeleteReport(*gin.Context)   {}
func (noopScanTaskHandler) DownloadReport(*gin.Context) {}

func TestScanReportRouteRequiresAuthentication(t *testing.T) {
	router := NewRouter(nil, noopAuthHandler{}, noopAuthService{}, noopTemplateHandler{}, noopScanTaskHandler{}, noopVulnerabilityHandler{}, noopAssetDomainHandler{}, noopAssetHostHandler{}, noopAssetConfigCenterHandler{}, noopThirdPartyAPIKeyHandler{}, noopSettingHandler{}, noopDashboardHandler{}, noopVulnerabilityIntelligenceHandler{}, nil, nil, nil, nil, nil)
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/scans/:id/report"},
		{http.MethodGet, "/api/v1/scan-reports"},
		{http.MethodGet, "/api/v1/scan-reports/:report_id"},
		{http.MethodDelete, "/api/v1/scan-reports/:report_id"},
		{http.MethodGet, "/api/v1/scan-reports/:report_id/download"},
	} {
		assertRouteRegistered(t, router.Routes(), route.method, route.path)
		path := strings.ReplaceAll(strings.ReplaceAll(route.path, ":report_id", strings.Repeat("a", 32)), ":id", "42")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(route.method, path, nil))
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status %d", route.method, path, w.Code)
		}
	}
	for _, route := range router.Routes() {
		if route.Method == http.MethodGet && route.Path == "/api/v1/scans/:id/report" {
			t.Fatal("legacy GET must not create export jobs")
		}
	}
}
