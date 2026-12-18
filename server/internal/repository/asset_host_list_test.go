package repository

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"

	"gorm.io/driver/mysql"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// TestAssetHostListPages compares complete pages with the unpaginated export.
func TestAssetHostListPages(t *testing.T) {
	ctx := context.Background()
	db := openAssetExportTestDB(t).WithContext(ctx)
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	hosts := []entity.AssetHost{
		{IPAddress: "192.0.2.1", LastAliveAt: &now, ScanCreatedAt: now, IsAlive: true,
			Owner: stringPointer("team"), OSType: stringPointer("ExampleOS"), OSVersion: stringPointer("1"),
			Region: stringPointer("west"), ManualNote: stringPointer("备注"),
			RelatedDomains: stringPointer(strings.Repeat("app.example.test,", 5000))},
		{IPAddress: "192.0.2.2", LastAliveAt: &now},
		{IPAddress: "192.0.2.3", LastAliveAt: &now, IsAlive: true},
		{IPAddress: "2001:db8::1", IsAlive: true},
		{IPAddress: "192.0.2.5"},
	}
	if err := db.Create(&hosts).Error; err != nil {
		t.Fatal(err)
	}
	findings := []entity.Vulnerability{
		{AssetHost: &hosts[0].IPAddress, Severity: "HIGH", Status: "risk_ignored"},
		{AssetHost: &hosts[0].IPAddress, Severity: "critical", Status: "Fixed"},
		{AssetHost: &hosts[0].IPAddress, Severity: "medium", Status: "ignored"},
		{AssetHost: &hosts[1].IPAddress, Severity: "critical", Status: "confirmed"},
		{AssetHost: &hosts[1].IPAddress, Severity: "high", Status: "confirmed"},
		{AssetHost: &hosts[2].IPAddress, Severity: "info", Status: "confirmed"},
		{AssetHost: &hosts[3].IPAddress, Severity: "low", Status: "confirmed"},
		{AssetHost: &hosts[4].IPAddress, Severity: "high", Status: "FALSE_POSITIVE"},
	}
	if err := db.Create(&findings).Error; err != nil {
		t.Fatal(err)
	}
	ports := []entity.AssetHostPort{
		{IPAddress: hosts[0].IPAddress, PortNumber: 443, PortProtocol: "tcp", IsAlive: true},
		{IPAddress: hosts[0].IPAddress, PortNumber: 443, PortProtocol: "udp", IsAlive: true},
		{IPAddress: hosts[0].IPAddress, PortNumber: 8443, PortProtocol: "tcp", IsAlive: true},
		{IPAddress: hosts[1].IPAddress, PortNumber: 443, IsAlive: false},
		{IPAddress: hosts[3].IPAddress, PortNumber: 443, IsAlive: true},
	}
	if err := db.Create(&ports).Error; err != nil {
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
	// Exercise both SQL generation paths on the same local SQLite fixture.
	for _, version := range []string{"5.7.44", "8.0.40"} {
		t.Run(version, func(t *testing.T) {
			dialect := mysql.New(mysql.Config{Conn: conn, SkipInitializeWithVersion: true, ServerVersion: version})
			hostDB, err := gorm.Open(dialect, &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			repo := NewAssetHostRepository(hostDB)
			empty, err := repo.List(ctx, dto.ListAssetHostsQuery{Page: math.MaxInt, PageSize: 100, HasPort: boolPointer(true)})
			if err != nil || empty.Total != 2 || empty.TotalPages != 1 || empty.Items == nil || len(empty.Items) != 0 {
				t.Fatalf("overflowing page offset should return an empty page with exact totals, err=%v", err)
			}
			page, err := repo.List(ctx, dto.ListAssetHostsQuery{RiskLevels: []string{"high"}})
			if err != nil || page.Total != 1 || len(page.Items) != 1 {
				t.Fatalf("expected one high-risk host, err=%v", err)
			}
			got := page.Items[0]
			if !reflect.DeepEqual(got.AssetHost, hosts[0]) || got.PortCount != 2 ||
				got.VulnerabilityCount != 2 || got.HighCount != 1 || got.MediumCount != 1 {
				t.Fatal("host fields, vulnerability totals or distinct port count changed")
			}
			for _, query := range []dto.ListAssetHostsQuery{
				{}, {Keyword: "192.0.2"}, {Keyword: "missing"}, {AssetAddress: "2001:db8"},
				{Owner: "team", OSType: "example", Region: "west"}, {IsAlive: boolPointer(true)},
				{HasPort: boolPointer(true)}, {HasPort: boolPointer(false)},
				{HasVulnerability: boolPointer(false)}, {HasVulnerability: boolPointer(true)},
				{RiskLevels: []string{"info"}}, {RiskLevels: []string{"critical", "high", "low"}},
				{RiskLevels: []string{"high"}, HasVulnerability: boolPointer(true), HasPort: boolPointer(true)},
				{RiskLevels: []string{"critical"}, HasVulnerability: boolPointer(false)},
			} {
				checkHostListPages(t, repo, query)
			}
		})
	}
}

// TestAssetHostListSnapshot changes a port between page selection and loading the rows.
func TestAssetHostListSnapshot(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "hosts.db")+"?_journal_mode=WAL"), &gorm.Config{})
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
	db = db.WithContext(ctx)
	if err := db.AutoMigrate(&entity.AssetHost{}, &entity.AssetHostPort{}, &entity.Vulnerability{}); err != nil {
		t.Fatal(err)
	}
	host := entity.AssetHost{IPAddress: "192.0.2.77"}
	port := entity.AssetHostPort{IPAddress: host.IPAddress, PortNumber: 443, IsAlive: true}
	if err := db.Create(&host).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&port).Error; err != nil {
		t.Fatal(err)
	}
	changed := false
	if err := db.Callback().Query().After("gorm:query").Register("change_port_after_page", func(tx *gorm.DB) {
		if changed || tx.Error != nil {
			return
		}
		changed = true
		if err := db.Model(&port).Update("is_alive", false).Error; err != nil {
			t.Fatal(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	repo := NewAssetHostRepository(db)
	query := dto.ListAssetHostsQuery{HasPort: boolPointer(true)}
	first, err := repo.List(ctx, query)
	if err != nil || !changed || first.Total != 1 || len(first.Items) != 1 || first.Items[0].PortCount != 1 {
		t.Fatalf("first page should still contain the original port, err=%v", err)
	}
	next, err := repo.List(ctx, query)
	if err != nil || next.Total != 0 || len(next.Items) != 0 {
		t.Fatalf("next request should see the updated port, err=%v", err)
	}
}

func checkHostListPages(t *testing.T, repo AssetHostRepository, query dto.ListAssetHostsQuery) {
	t.Helper()
	ctx := context.Background()
	var want []AssetHostListRecord
	if err := repo.EachFiltered(ctx, query, func(row AssetHostExportRecord) error {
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
		if page.Page != query.Page || page.PageSize != query.PageSize || page.Total != len(want) ||
			page.TotalPages != pages || page.Items == nil || len(page.Items) != end-start {
			t.Fatalf("incorrect page metadata for %+v, total=%d pages=%d rows=%d", query, page.Total, page.TotalPages, len(page.Items))
		}
		for i := range page.Items {
			if !reflect.DeepEqual(page.Items[i], want[start+i]) {
				t.Fatalf("query %+v: row %d differs from export", query, i)
			}
		}
	}
}

// BenchmarkAssetHostList includes pagination, exact totals and all host fields.
func BenchmarkAssetHostList(b *testing.B) {
	ctx := context.Background()
	db := openDashboardTestDB(b).WithContext(ctx)
	hosts := make([]entity.AssetHost, 5000)
	for i := range hosts {
		when := time.Unix(int64(i/3), 0).UTC()
		hosts[i] = entity.AssetHost{IPAddress: fmt.Sprintf("10.99.%d.%d", i/250, i%250+1), LastAliveAt: &when}
	}
	createDashboardRows(b, db, &hosts)
	for _, stmt := range []string{
		`INSERT INTO manscan_vulnerabilities(asset_host, severity, status)
		 SELECT ip_address, column1, column2 FROM manscan_asset_host CROSS JOIN
		 (VALUES ('high','confirmed'), ('medium','ignored'), ('low','risk_ignored'), ('critical','fixed'))`,
		`INSERT INTO manscan_asset_host_port(ip_address, port_number, port_protocol, is_alive)
		 SELECT ip_address, column1, column2, column1 <> 3004 FROM manscan_asset_host
		 CROSS JOIN (VALUES(3000),(3001),(3002),(3003),(3004))
		 CROSS JOIN (SELECT 'tcp' AS column2 UNION ALL SELECT 'udp')`,
		"CREATE UNIQUE INDEX uk_ip_address ON manscan_asset_host(ip_address)",
		"CREATE INDEX idx_last_alive_at ON manscan_asset_host(last_alive_at)",
		"CREATE INDEX idx_asset_host_port ON manscan_vulnerabilities(asset_host,asset_port)",
		"CREATE INDEX idx_ip_address ON manscan_asset_host_port(ip_address)",
		"CREATE INDEX idx_is_alive ON manscan_asset_host_port(is_alive)",
		"CREATE UNIQUE INDEX uk_ip_protocol_port ON manscan_asset_host_port(ip_address,port_protocol,port_number,service_name)",
		"ANALYZE",
	} {
		if err := db.Exec(stmt).Error; err != nil {
			b.Fatal(err)
		}
	}
	repo := NewAssetHostRepository(db)
	for _, tc := range []struct {
		name  string
		query dto.ListAssetHostsQuery
	}{
		{"first", dto.ListAssetHostsQuery{Page: 1, PageSize: 10}},
		{"search", dto.ListAssetHostsQuery{Page: 5, PageSize: 20, Keyword: "10.99.1"}},
		{"deep", dto.ListAssetHostsQuery{Page: 300, PageSize: 10}},
		{"risk", dto.ListAssetHostsQuery{Page: 1, PageSize: 10, RiskLevels: []string{"high"}}},
		{"port", dto.ListAssetHostsQuery{Page: 1, PageSize: 10, HasPort: boolPointer(true)}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				page, err := repo.List(ctx, tc.query)
				if err != nil || len(page.Items) != tc.query.PageSize || page.Items[0].VulnerabilityCount != 3 || page.Items[0].PortCount != 4 {
					b.Fatalf("unexpected host list results, err=%v", err)
				}
			}
		})
	}
}
