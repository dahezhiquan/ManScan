package repository

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
	"gorm.io/driver/mysql"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newScreenshotTestRepository(t *testing.T) AssetDomainScreenshotRepository {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "screenshots.db")+"?_busy_timeout=5000&_journal_mode=WAL"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Error(err)
		}
	})
	repo := NewAssetDomainScreenshotRepository(db)
	if err := repo.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestAssetDomainScreenshotRepositoryPersistsHistory(t *testing.T) {
	t.Parallel()
	repo := newScreenshotTestRepository(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 15, 30, 123456000, time.UTC)
	for i, domain := range []string{"app.example.test:443", "app.example.test:443", "other.example.test:443", "app.example.test:443"} {
		capturedAt := now
		if i == 0 {
			capturedAt = now.Add(-time.Hour)
		}
		record := &entity.AssetDomainScreenshot{Domain: domain, CapturedAt: capturedAt, ContentType: "image/png", ImageSize: 5, ImageBase64: base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("img-%d", i)))}
		if err := repo.Create(ctx, record); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := repo.Latest(ctx, "app.example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if latest.ID != 4 || latest.ImageBase64 != base64.StdEncoding.EncodeToString([]byte("img-3")) || !latest.CapturedAt.Equal(now) {
		t.Fatalf("unexpected latest: %+v", latest)
	}
	page, err := repo.List(ctx, "app.example.test:443", 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || page.TotalPages != 2 || len(page.Items) != 2 || page.Items[0].ID != 4 || page.Items[1].ID != 2 {
		t.Fatalf("unexpected page: %+v", page)
	}
	if page.Items[0].ImageBase64 != "" || page.Items[0].ImageSize != 5 {
		t.Fatalf("list must return metadata only: %+v", page.Items[0])
	}
	batch, err := repo.FindByIDs(ctx, []int64{4, 2})
	if err != nil || len(batch) != 2 || batch[0].ImageBase64 == "" || batch[1].ImageBase64 == "" {
		t.Fatalf("batch size=%d err=%v", len(batch), err)
	}
	image, err := repo.FindByID(ctx, page.Items[0].ID)
	if err != nil || image.ImageBase64 != latest.ImageBase64 {
		t.Fatalf("image=%+v err=%v", image, err)
	}
	last, err := repo.List(ctx, "app.example.test:443", 2, 2)
	if err != nil || len(last.Items) != 1 || last.Items[0].ID != 1 {
		t.Fatalf("last page=%+v err=%v", last, err)
	}
	empty, err := repo.List(ctx, "app.example.test:443", math.MaxInt, 20)
	if err != nil || len(empty.Items) != 0 || empty.Total != 3 {
		t.Fatalf("out of range page=%+v err=%v", empty, err)
	}
	if _, err := repo.Latest(ctx, "app.example.test:443' OR 1=1 --"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("unexpected exact-domain query result: %v", err)
	}
}

func TestAssetDomainScreenshotRepositoryRefreshesIdenticalContent(t *testing.T) {
	t.Parallel()
	repo := newScreenshotTestRepository(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	first := &entity.AssetDomainScreenshot{Domain: "app.example.test:443", CapturedAt: now, ContentType: "image/png", ImageSize: 5, ImageBase64: "aW1hZ2U="}
	if err := repo.Create(ctx, first); err != nil {
		t.Fatal(err)
	}
	// Different Base64, including case-only changes, must remain distinct.
	other := *first
	other.ImageBase64, other.CapturedAt = "AW1hZ2U=", now.Add(time.Minute)
	if err := repo.Create(ctx, &other); err != nil {
		t.Fatal(err)
	}
	repeat := *first
	repeat.CapturedAt = now.Add(2 * time.Minute)
	// Deduplication must update only captured_at, not image metadata.
	repeat.ContentType, repeat.ImageSize = "image/jpeg", 100
	if err := repo.Create(ctx, &repeat); err != nil {
		t.Fatal(err)
	}
	latest, err := repo.Latest(ctx, first.Domain)
	if err != nil {
		t.Fatal(err)
	}
	if latest.ID != first.ID || repeat.ID != first.ID || !latest.CapturedAt.Equal(repeat.CapturedAt) || latest.ContentType != first.ContentType || latest.ImageSize != first.ImageSize || latest.ImageBase64 != first.ImageBase64 {
		t.Fatalf("unexpected refreshed image: %+v", latest)
	}
	older := *first
	if err := repo.Create(ctx, &older); err != nil {
		t.Fatal(err)
	}
	if !older.CapturedAt.Equal(repeat.CapturedAt) {
		t.Fatalf("older write moved capture time backwards: %s", older.CapturedAt)
	}
	for _, domain := range []string{"other.example.test:443", "app.example.test:80"} {
		independent := *first
		independent.Domain = domain
		if err := repo.Create(ctx, &independent); err != nil {
			t.Fatal(err)
		}
		if independent.ID == first.ID {
			t.Fatalf("different domain reused image: %s", domain)
		}
	}
	page, err := repo.List(ctx, first.Domain, 1, 10)
	if err != nil || page.Total != 2 || page.Items[0].ID != first.ID || page.Items[1].ID != other.ID {
		t.Fatalf("unexpected history: %+v err=%v", page, err)
	}
}

func TestAssetDomainScreenshotRepositoryConcurrentDeduplication(t *testing.T) {
	t.Parallel()
	repo := newScreenshotTestRepository(t)
	db := repo.(*assetDomainScreenshotRepository).db
	secondDB, err := gorm.Open(sqlite.Open(db.Dialector.(*sqlite.Dialector).DSN), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := secondDB.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := sqlDB.Close(); err != nil {
			t.Error(err)
		}
	}()
	repositories := []AssetDomainScreenshotRepository{repo, NewAssetDomainScreenshotRepository(secondDB)}
	const workers = 12
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	start := make(chan struct{})
	ids := make(chan int64, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			record := &entity.AssetDomainScreenshot{Domain: "app.example.test:443", CapturedAt: now.Add(time.Duration(i) * time.Minute), ContentType: "image/png", ImageSize: 5, ImageBase64: "aW1hZ2U="}
			if err := repositories[i%len(repositories)].Create(context.Background(), record); err != nil {
				t.Error(err)
				return
			}
			ids <- record.ID
		}()
	}
	close(start)
	wg.Wait()
	close(ids)
	page, err := repo.List(context.Background(), "app.example.test:443", 1, 20)
	if err != nil || page.Total != 1 || !page.Items[0].CapturedAt.Equal(now.Add((workers-1)*time.Minute)) {
		t.Fatalf("unexpected concurrent result: %+v err=%v", page, err)
	}
	for id := range ids {
		if id != page.Items[0].ID {
			t.Fatalf("unstable ID: %d", id)
		}
	}
}

func TestAssetDomainScreenshotRepositoryDeduplicatesLegacyRows(t *testing.T) {
	t.Parallel()
	repo := newScreenshotTestRepository(t)
	db := repo.(*assetDomainScreenshotRepository).db
	ctx := context.Background()
	// Simulate an existing table from before dedup_key was introduced.
	if err := db.Migrator().DropIndex(&entity.AssetDomainScreenshot{}, "uk_screenshot_dedup"); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrator().DropColumn(&entity.AssetDomainScreenshot{}, "dedup_key"); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	for range 2 {
		if err := db.Exec("INSERT INTO manscan_asset_domain_screenshots (domain, captured_at, content_type, image_size, image_base64) VALUES (?, ?, ?, ?, ?)", "app.example.test:443", now, "image/png", 5, "aW1hZ2U=").Error; err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := repo.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	record := &entity.AssetDomainScreenshot{Domain: "app.example.test:443", CapturedAt: now.Add(time.Hour), ContentType: "image/png", ImageSize: 5, ImageBase64: "aW1hZ2U="}
	if err := repo.Create(ctx, record); err != nil {
		t.Fatal(err)
	}
	page, err := repo.List(ctx, record.Domain, 1, 10)
	if err != nil || page.Total != 2 || page.Items[0].ID != 1 || record.ID != 1 || !page.Items[0].CapturedAt.Equal(record.CapturedAt) {
		t.Fatalf("legacy history was duplicated or lost: %+v err=%v", page, err)
	}
	stored, err := repo.FindByID(ctx, record.ID)
	if err != nil || stored.ImageBase64 != record.ImageBase64 {
		t.Fatalf("legacy content changed: %+v err=%v", stored, err)
	}
}

func TestAssetDomainScreenshotRepositoryMySQLDeduplicationSQL(t *testing.T) {
	db, err := gorm.Open(mysql.New(mysql.Config{DSN: "fixture:fixture@tcp(127.0.0.1:3306)/fixture", SkipInitializeWithVersion: true}), &gorm.Config{
		DryRun: true, DisableAutomaticPing: true, SkipDefaultTransaction: true, Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	queries := 0
	var insertSQL, legacySQL string
	if err := db.Callback().Query().After("gorm:query").Register("screenshot_query_fixture", func(tx *gorm.DB) {
		queries++
		if queries == 1 {
			legacySQL = tx.Statement.SQL.String()
			tx.Error = gorm.ErrRecordNotFound
		} else {
			tx.Statement.Dest.(*entity.AssetDomainScreenshot).ID = 7
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Create().After("gorm:create").Register("screenshot_insert_fixture", func(tx *gorm.DB) {
		insertSQL = tx.Statement.SQL.String()
	}); err != nil {
		t.Fatal(err)
	}
	record := &entity.AssetDomainScreenshot{Domain: "app.example.test:443", CapturedAt: time.Now(), ContentType: "image/png", ImageSize: 5, ImageBase64: "aW1hZ2U="}
	if err := NewAssetDomainScreenshotRepository(db).Create(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(legacySQL, "BINARY domain = ? AND BINARY image_base64 = ?") {
		t.Fatalf("legacy comparison must be exact and parameterized: %s", legacySQL)
	}
	_, update, ok := strings.Cut(insertSQL, "ON DUPLICATE KEY UPDATE ")
	if !ok || update != "`captured_at`=CASE WHEN captured_at < ? THEN ? ELSE captured_at END" {
		t.Fatalf("unexpected MySQL conflict update: %s", insertSQL)
	}
	if strings.Contains(insertSQL, record.ImageBase64) || strings.Contains(legacySQL, record.Domain) || record.ID != 7 {
		t.Fatal("expected parameterized SQL and stable stored ID")
	}
}

func TestAssetDomainScreenshotRepositoryMissingAndCancelled(t *testing.T) {
	t.Parallel()
	repo := newScreenshotTestRepository(t)
	if _, err := repo.Latest(context.Background(), "missing.example.test:443"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing image: %v", err)
	}
	page, err := repo.List(context.Background(), "missing.example.test:443", 1, 10)
	if err != nil || page.Total != 0 || len(page.Items) != 0 {
		t.Fatalf("empty page=%+v err=%v", page, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := repo.Create(ctx, &entity.AssetDomainScreenshot{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled create: %v", err)
	}
}

func TestAssetDomainScreenshotMigrationRemovesFileMetadata(t *testing.T) {
	t.Parallel()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "legacy.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Error(err)
		}
	})
	repo := NewAssetDomainScreenshotRepository(db)
	ctx := context.Background()
	if err := repo.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("ALTER TABLE manscan_asset_domain_screenshots ADD COLUMN `file_name` TEXT NOT NULL DEFAULT ''").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE manscan_asset_domain (id INTEGER PRIMARY KEY, domain TEXT, `screenshot_path` TEXT)").Error; err != nil {
		t.Fatal(err)
	}
	record := &entity.AssetDomainScreenshot{Domain: "app.example.test:443", CapturedAt: time.Now(), ContentType: "image/png", ImageSize: 5, ImageBase64: "aW1hZ2U="}
	if err := repo.Create(ctx, record); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := repo.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if db.Migrator().HasColumn(&entity.AssetDomainScreenshot{}, "file_name") || db.Migrator().HasColumn(&entity.AssetDomain{}, "screenshot_path") {
		t.Fatal("obsolete local file columns remain")
	}
	stored, err := repo.FindByID(ctx, record.ID)
	if err != nil || stored.ImageBase64 != record.ImageBase64 {
		t.Fatalf("image lost in migration: %v", err)
	}
}
