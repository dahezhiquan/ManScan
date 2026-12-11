package repository

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestMonitorHistoryPersistencePaginationAndRetention(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.db")
	open := func() (*gorm.DB, func()) {
		db, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
		if err != nil {
			t.Fatal(err)
		}
		sqlDB, err := db.DB()
		if err != nil {
			t.Fatal(err)
		}
		return db, func() {
			if err := sqlDB.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	db, closeDB := open()
	repo := NewMonitorHistoryRepository(db)
	ctx := context.Background()
	if err := db.WithContext(ctx).AutoMigrate(&entity.MonitorMetricSnapshot{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	cutoff := now.Add(-7 * 24 * time.Hour)
	for _, sample := range []struct {
		instance string
		at       time.Time
	}{
		{"alpha", cutoff.Add(-time.Microsecond)}, {"beta", cutoff.Add(-time.Second)},
		{"alpha", cutoff}, {"alpha", now.Add(-time.Second)}, {"alpha", now.Add(-time.Second)},
		{"beta", now.Add(-time.Second)}, {"alpha", now},
	} {
		if err := repo.Create(ctx, &entity.MonitorMetricSnapshot{InstanceID: sample.instance, CollectedAt: sample.at, Payload: `{"items":[]}`}); err != nil {
			t.Fatal(err)
		}
	}
	closeDB()
	// A fresh connection and repository can read history without a running sampler.
	db, closeDB = open()
	defer closeDB()
	repo = NewMonitorHistoryRepository(db)
	rows, err := repo.List(ctx, "alpha", cutoff, now, 0, 2)
	if err != nil || len(rows) != 2 || rows[0].ID != 5 || rows[1].ID != 4 {
		t.Fatalf("page=%+v err=%v", rows, err)
	}
	rows, err = repo.List(ctx, "alpha", cutoff, now, rows[1].ID, 2)
	if err != nil || len(rows) != 1 || rows[0].ID != 3 {
		t.Fatalf("next page=%+v err=%v", rows, err)
	}
	for _, expected := range []int64{1, 1, 0} {
		n, err := repo.DeleteBefore(ctx, cutoff, 1)
		if err != nil || n != expected {
			t.Fatalf("deleted=%d err=%v", n, err)
		}
	}
	var remaining int64
	if err := db.Model(&entity.MonitorMetricSnapshot{}).Count(&remaining).Error; err != nil || remaining != 5 {
		t.Fatalf("remaining=%d err=%v", remaining, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := repo.List(cancelled, "alpha", cutoff, now, 0, 2); err == nil {
		t.Fatal("cancelled read succeeded")
	}
	if _, err := repo.DeleteBefore(cancelled, cutoff, 1); err == nil {
		t.Fatal("cancelled delete succeeded")
	}
}
