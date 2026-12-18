package repository

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"

	"gorm.io/driver/mysql"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// TestAssetDomainListPageMatchesExport checks every field against the unpaginated list.
func TestAssetDomainListPageMatchesExport(t *testing.T) {
	db := openAssetExportTestDB(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 17, 3, 0, 0, 0, time.UTC)
	assets := []entity.AssetDomain{
		{Domain: "app.example.test:443", LastAliveAt: &now, IsAlive: true,
			Owner: stringPointer("team"), Region: stringPointer("region"), Title: stringPointer("Portal"),
			ManualNote: stringPointer("note"), HTTPStatusCode: assetDomainTestPtr(uint(200)), FirstAliveAt: &now,
			HasForm: boolPointer(true), HasUpload: boolPointer(false), HasAdmin: boolPointer(true),
			HasUCLogin: boolPointer(false), HasBaiduLogin: boolPointer(true),
			Request:  stringPointer("GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n"),
			Response: stringPointer(strings.Repeat("长响应", 12000))},
		{Domain: "app.example.test:8443", LastAliveAt: &now, IsAlive: true},
		{Domain: "info.example.test:443", LastAliveAt: &now},
		{Domain: "empty.example.test:443"},
		{Domain: "other.example.test:443", IsAlive: true},
	}
	if err := db.WithContext(ctx).Create(&assets).Error; err != nil {
		t.Fatal(err)
	}
	for i, row := range []struct {
		asset            int
		status, severity string
	}{
		{0, "risk_ignored", "High"}, {0, "FIXED", "critical"}, {0, "ignored", "medium"},
		{1, "confirmed", "critical"}, {1, "confirmed", "high"},
		{2, "confirmed", "info"}, {3, "False_Positive", "critical"},
	} {
		v := testVulnerability(fmt.Sprint(i), row.severity, assets[row.asset].Domain, now)
		v.Status = row.status
		if err := db.WithContext(ctx).Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	components := []entity.AssetDomainServiceAsset{
		{Domain: assets[0].Domain, AppName: "one", IsAlive: true},
		{Domain: assets[0].Domain, AppName: "two", IsAlive: true},
		{Domain: assets[1].Domain, AppName: "inactive"},
		{Domain: assets[4].Domain, AppName: "three", IsAlive: true},
	}
	if err := db.WithContext(ctx).Create(&components).Error; err != nil {
		t.Fatal(err)
	}
	// 两种 MySQL 方言都在同一个 SQLite 内存库上验证结果，不连接外部数据库。
	conn, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, version := range []string{"5.7.44", "8.0.40"} {
		t.Run(version, func(t *testing.T) {
			dialect := mysql.New(mysql.Config{
				Conn: conn, SkipInitializeWithVersion: true, ServerVersion: version,
			})
			domainDB, err := gorm.Open(dialect, &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
			if err != nil {
				t.Fatal(err)
			}
			checkDomainListPages(t, NewAssetDomainRepository(domainDB))
		})
	}
}

func checkDomainListPages(t *testing.T, repo AssetDomainRepository) {
	t.Helper()
	ctx := context.Background()
	page, err := repo.List(ctx, dto.ListAssetDomainsQuery{RiskLevels: []string{"high"}})
	if err != nil || page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("expected exactly one high risk domain, err=%v", err)
	}
	item := page.Items[0]
	if item.Domain != "app.example.test:443" || item.HighCount != 1 || item.MediumCount != 1 ||
		item.VulnerabilityCount != 2 || item.ComponentCount != 2 || item.Response == nil ||
		*item.Response != strings.Repeat("长响应", 12000) {
		t.Fatal("high risk domain statistics or response changed")
	}
	for _, query := range []dto.ListAssetDomainsQuery{
		{}, {Keyword: "APP"}, {Title: "portal", Owner: "team", Region: "region"},
		{IsAlive: boolPointer(true)}, {AssetAddress: "example.test:443"}, {Keyword: "missing"},
		{HasComponent: boolPointer(true)}, {HasComponent: boolPointer(false)},
		{HasVulnerability: boolPointer(true)}, {HasVulnerability: boolPointer(false)},
		{RiskLevels: []string{"high", "critical"}}, {RiskLevels: []string{"info"}},
		{RiskLevels: []string{"critical"}, HasVulnerability: boolPointer(false)},
		{RiskLevels: []string{"high"}, HasVulnerability: boolPointer(true), HasComponent: boolPointer(true)},
	} {
		var want []AssetDomainListRecord
		if err := repo.EachFiltered(ctx, query, func(row AssetDomainExportRecord) error {
			want = append(want, row.List)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		query.PageSize = 2
		pages := (len(want) + query.PageSize - 1) / query.PageSize
		for query.Page = 1; query.Page <= pages+1; query.Page++ {
			page, err := repo.List(ctx, query)
			if err != nil {
				t.Fatalf("query %+v: %v", query, err)
			}
			start := min((query.Page-1)*query.PageSize, len(want))
			end := min(start+query.PageSize, len(want))
			if page.Total != len(want) || page.TotalPages != pages || page.Page != query.Page ||
				page.PageSize != query.PageSize || page.Items == nil || len(page.Items) != end-start {
				t.Fatalf("query %+v: total=%d pages=%d items=%d, want %d/%d/%d", query, page.Total, page.TotalPages, len(page.Items), len(want), pages, end-start)
			}
			for i, item := range page.Items {
				if !reflect.DeepEqual(item, want[start+i]) {
					t.Fatalf("query %+v: item %d differs from export for %s", query, i, want[start+i].Domain)
				}
			}
		}
	}
}

// BenchmarkAssetDomainList measures complete repository calls including exact totals.
func BenchmarkAssetDomainList(b *testing.B) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		b.Fatal(err)
	}
	conn, err := db.DB()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := conn.Close(); err != nil {
			b.Error(err)
		}
	})
	db = db.WithContext(ctx)
	if err := db.AutoMigrate(&entity.AssetDomain{}, &entity.Vulnerability{}, &entity.AssetDomainServiceAsset{}); err != nil {
		b.Fatal(err)
	}
	for _, stmt := range []string{
		"WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i < 5000) INSERT INTO manscan_asset_domain(domain, last_alive_at) SELECT 'site-' || i || '.example.test:443', '2026-12-17 00:00:00' FROM n",
		"INSERT INTO manscan_vulnerabilities(asset_endpoint, severity, status) SELECT domain, 'high', 'confirmed' FROM manscan_asset_domain CROSS JOIN (VALUES(1),(2),(3),(4))",
		"INSERT INTO manscan_asset_domain_service_assets(domain, app_name, is_alive, first_found_at, last_found_at) SELECT domain, 'demo', 1, last_alive_at, last_alive_at FROM manscan_asset_domain",
		"CREATE UNIQUE INDEX uk_domain ON manscan_asset_domain(domain)",
		"CREATE INDEX idx_last_alive_at ON manscan_asset_domain(last_alive_at)",
		"CREATE INDEX idx_domain ON manscan_asset_domain_service_assets(domain)",
	} {
		if err := db.Exec(stmt).Error; err != nil {
			b.Fatal(err)
		}
	}
	repo := NewAssetDomainRepository(db)
	for _, tc := range []struct {
		name  string
		query dto.ListAssetDomainsQuery
	}{
		{"first", dto.ListAssetDomainsQuery{Page: 1, PageSize: 10}},
		{"search", dto.ListAssetDomainsQuery{Keyword: "site-2", Page: 5, PageSize: 20}},
		{"risk", dto.ListAssetDomainsQuery{RiskLevels: []string{"high"}, Page: 1, PageSize: 10}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				page, err := repo.List(ctx, tc.query)
				if err != nil || len(page.Items) != tc.query.PageSize || page.Items[0].HighCount != 4 || page.Items[0].ComponentCount != 1 {
					b.Fatalf("unexpected page: %+v, err=%v", page, err)
				}
			}
		})
	}
}
