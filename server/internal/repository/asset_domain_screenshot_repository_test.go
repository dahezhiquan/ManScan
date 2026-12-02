package repository

import (
	"context"
	"errors"
	"math"
	"path/filepath"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newScreenshotTestRepository(t *testing.T) AssetDomainScreenshotRepository {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "screenshots.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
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
		record := &entity.AssetDomainScreenshot{Domain: domain, CapturedAt: capturedAt, ContentType: "image/png", ImageSize: 5, ImageBase64: "aW1hZ2U="}
		if err := repo.Create(ctx, record); err != nil {
			t.Fatal(err)
		}
	}
	latest, err := repo.Latest(ctx, "app.example.test:443")
	if err != nil {
		t.Fatal(err)
	}
	if latest.ID != 4 || latest.ImageBase64 != "aW1hZ2U=" || !latest.CapturedAt.Equal(now) {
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
