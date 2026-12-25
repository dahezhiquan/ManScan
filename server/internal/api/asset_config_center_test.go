package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/handler"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/errcode"
	"ManScan/server/internal/pkg/response"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestAssetConfigCenterRolePermissions(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "configs.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.AutoMigrate(&entity.AssetConfigCenter{}); err != nil {
		t.Fatal(err)
	}
	repo := repository.NewAssetConfigCenterRepository(db)
	h := handler.NewAssetConfigCenterHandler(service.NewAssetConfigCenterService(repo))
	router := NewRouter(nil, noopAuthHandler{}, testRoleAuth{}, noopTemplateHandler{}, noopScanTaskHandler{}, noopVulnerabilityHandler{}, noopAssetDomainHandler{}, noopAssetHostHandler{}, h, noopThirdPartyAPIKeyHandler{}, noopSettingHandler{}, noopDashboardHandler{}, noopVulnerabilityIntelligenceHandler{}, nil, nil, nil, nil, nil)
	call := func(role, method, suffix, body string, status, code int) {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/asset-config-centers"+suffix, strings.NewReader(body))
		if role != "" {
			req.Header.Set("Authorization", "Bearer "+role)
		}
		req.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		router.ServeHTTP(out, req)
		var env response.Envelope
		if err := json.Unmarshal(out.Body.Bytes(), &env); err != nil {
			t.Fatal(err)
		}
		if out.Code != status || env.Code != code || (code != errcode.Success && env.Data != nil) {
			t.Fatalf("role=%q %s %s HTTP %d: %s", role, method, suffix, out.Code, out.Body)
		}
	}

	const maintainer = "asset_maintainer"
	const allow = `{"item_name":"one.example.test","big_category":"scanDisabled","small_category":"示例","status":"enabled"}`
	const edited = `{"item_name":"two.example.test","big_category":"scanDisabled","small_category":"示例","status":"disabled","description":"已更新"}`
	const network = `{"item_name":"192.0.2.0/24","big_category":"network","small_category":"示例","status":"enabled"}`
	call("", "POST", "", allow, 401, errcode.Unauthorized)
	call(maintainer, "POST", "", allow, 200, errcode.Success)
	call(maintainer, "POST", "", allow, 400, errcode.InvalidParams)
	call(maintainer, "PUT", "/1", edited, 200, errcode.Success)
	call(maintainer, "PUT", "/1", edited, 200, errcode.Success)
	call(maintainer, "PUT", "/99", allow, 404, errcode.NotFound)
	call("admin", "POST", "", network, 200, errcode.Success)
	for _, role := range []string{"user", maintainer, "admin"} {
		call(role, "GET", "", "", 200, errcode.Success)
	}
	for _, role := range []string{"user", "unknown"} {
		call(role, "POST", "", allow, 403, errcode.Forbidden)
		call(role, "PUT", "/1", allow, 403, errcode.Forbidden)
		call(role, "DELETE", "/1", "", 403, errcode.Forbidden)
	}
	for _, category := range []string{"network", "passive_traffic_addresses", "scandisabled", "scanDisabledExtra"} {
		body := strings.Replace(allow, "scanDisabled", category, 1)
		call(maintainer, "POST", "", body, 403, errcode.Forbidden)
		call(maintainer, "PUT", "/1", body, 403, errcode.Forbidden)
	}
	call(maintainer, "PUT", "/2", allow, 403, errcode.Forbidden)
	call(maintainer, "PUT", "/2", network, 403, errcode.Forbidden)
	call(maintainer, "DELETE", "/1", "", 403, errcode.Forbidden)
	call(maintainer, "DELETE", "/2", "", 403, errcode.Forbidden)

	first, err := repo.FindByID(t.Context(), 1)
	if err != nil || first.BigCategory != "scanDisabled" || first.ItemName != "two.example.test" || first.Status != "disabled" || first.Description == nil || *first.Description != "已更新" {
		t.Fatalf("unexpected allowlist item: %+v, err=%v", first, err)
	}
	second, err := repo.FindByID(t.Context(), 2)
	if err != nil || second.BigCategory != "network" || second.ItemName != "192.0.2.0/24" {
		t.Fatalf("unexpected network item: %+v, err=%v", second, err)
	}
	call("admin", "PUT", "/2", allow, 200, errcode.Success)
	call("admin", "DELETE", "/1", "", 200, errcode.Success)
}
