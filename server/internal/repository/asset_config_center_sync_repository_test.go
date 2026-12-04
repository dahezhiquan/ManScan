package repository

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestAssetConfigCenterSyncRepositoryBatchesAndCategoryGuard(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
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
	if err := db.AutoMigrate(&entity.AssetConfigCenter{}); err != nil {
		t.Fatal(err)
	}
	repo := NewAssetConfigCenterSyncRepository(db)
	const category = "test-category"
	var items []entity.AssetConfigCenter
	var ids []int64
	for i := 1; i <= 1001; i++ {
		items = append(items, entity.AssetConfigCenter{ID: int64(i), ItemName: fmt.Sprintf("2001:db8::%x", i), BigCategory: "old", SmallCategory: category, Status: "disabled"})
		ids = append(ids, int64(i))
	}
	items = append(items, entity.AssetConfigCenter{ID: 1002, ItemName: "192.0.2.1", BigCategory: "other", SmallCategory: "other-category", Status: "disabled"})
	ids = append(ids, 1002)
	ctx := context.Background()
	err = repo.WithTransaction(ctx, func(tx AssetConfigCenterSyncRepository) error {
		if err := tx.CreateBatch(ctx, items); err != nil {
			return err
		}
		return tx.UpdateCategoryStatus(ctx, category, ids, "scanDisabled", "enabled")
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := repo.ListBySmallCategory(ctx, category)
	if err != nil || len(rows) != 1001 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	for _, row := range rows {
		if row.BigCategory != "scanDisabled" || row.Status != "enabled" {
			t.Fatal("incomplete batched update")
		}
	}
	deleted, err := repo.DeleteBySmallCategoryIDs(ctx, category, ids)
	if err != nil || deleted != 1001 {
		t.Fatalf("deleted=%d err=%v", deleted, err)
	}
	var other entity.AssetConfigCenter
	if err := db.First(&other, 1002).Error; err != nil {
		t.Fatal(err)
	}
	if other.BigCategory != "other" || other.Status != "disabled" {
		t.Fatal("another category was modified")
	}
	if deleted, err := repo.DeleteBySmallCategoryIDs(ctx, category, nil); err != nil || deleted != 0 {
		t.Fatalf("empty IDs: deleted=%d err=%v", deleted, err)
	}
}
