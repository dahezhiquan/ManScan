package repository

import (
	"context"
	"path/filepath"
	"testing"

	"ManScan/server/internal/model/entity"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestCVEListConnectionSessionIsolation(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "components.db")), &gorm.Config{})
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
	if err := db.AutoMigrate(&entity.VulnerabilityIntelligenceComponent{}, &entity.VulnerabilityIntelligenceRecord{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: "CVE-2099-12345"}).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	err = db.WithContext(ctx).Connection(func(conn *gorm.DB) error {
		var acquired int
		if err := conn.Raw("SELECT 1").Scan(&acquired).Error; err != nil {
			return err
		}
		repo := &cveListComponentsRepository{db: conn}
		if _, _, err := repo.CountIDs(ctx, ""); err != nil {
			return err
		}
		if _, err := repo.ListIDs(ctx, "", 500); err != nil {
			return err
		}
		if _, err := repo.LockRecords(ctx, "CVE-2099-12345"); err != nil {
			return err
		}
		return repo.WithTransaction(ctx, func(tx CVEListComponentsRepository) error {
			if _, err := tx.LockRecords(ctx, "CVE-2099-12345"); err != nil {
				return err
			}
			if _, err := tx.ListComponents(ctx, "CVE-2099-12345"); err != nil {
				return err
			}
			return tx.CreateComponents(ctx, []entity.VulnerabilityIntelligenceComponent{{VulnerabilityID: "CVE-2099-12345", Source: "cvelist", ComponentKey: "test", Product: "Example"}})
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Model(&entity.VulnerabilityIntelligenceComponent{}).Where("source = ?", "cvelist").Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("reported successful insert, but stored %d rows", count)
	}
}
