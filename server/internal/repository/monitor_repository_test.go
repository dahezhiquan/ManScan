package repository

import (
	"ManScan/server/internal/model/entity"
	"context"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"testing"
)

func TestMonitorScreenshotUsage(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := sqlDB.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := db.AutoMigrate(&entity.AssetDomainScreenshot{}); err != nil {
		t.Fatal(err)
	}
	repo := NewMonitorRepository(db)
	size, count, err := repo.ScreenshotUsage(context.Background())
	if err != nil || size != 0 || count != 0 {
		t.Fatal("empty aggregation failed")
	}
	for _, value := range []int64{100, 200, -1} {
		if err := db.Create(&entity.AssetDomainScreenshot{Domain: "https://asset.example.test", ContentType: "image/png", ImageSize: value, ImageBase64: "fictional"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	size, count, err = repo.ScreenshotUsage(context.Background())
	if err != nil || size != 300 || count != 3 {
		t.Fatalf("size=%d count=%d err=%v", size, count, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := repo.ScreenshotUsage(ctx); err == nil {
		t.Fatal("canceled query accepted")
	}
}
