package repository

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// Exercise the MySQL lock branch with real SQLite transactions; only lock SQL is simulated.
type cvelistLockTestDialector struct{ gorm.Dialector }

func (cvelistLockTestDialector) Name() string { return "mysql" }

func (d cvelistLockTestDialector) SavePoint(tx *gorm.DB, name string) error {
	return d.Dialector.(gorm.SavePointerDialectorInterface).SavePoint(tx, name)
}

func (d cvelistLockTestDialector) RollbackTo(tx *gorm.DB, name string) error {
	return d.Dialector.(gorm.SavePointerDialectorInterface).RollbackTo(tx, name)
}

func TestCVEListConnectionSessionIsolation(t *testing.T) {
	for _, size := range []int{100, 101, 250} {
		t.Run(fmt.Sprintf("components_%d", size), func(t *testing.T) {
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
			const id = "CVE-2099-12345"
			if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: id}).Error; err != nil {
				t.Fatal(err)
			}
			var lockConn gorm.ConnPool
			acquired, released := 0, 0
			if err := db.Callback().Row().Before("gorm:row").Register("simulate_cvelist_named_lock", func(tx *gorm.DB) {
				query := tx.Statement.SQL.String()
				switch {
				case strings.HasPrefix(query, "SELECT GET_LOCK("):
					acquired++
					lockConn = tx.Statement.ConnPool
				case strings.HasPrefix(query, "SELECT RELEASE_LOCK("):
					released++
					if tx.Statement.ConnPool != lockConn {
						t.Error("lock released on a different connection")
					}
					if err := tx.Statement.Context.Err(); err != nil {
						t.Errorf("cleanup context is cancelled: %v", err)
					}
				default:
					return
				}
				tx.Statement.SQL.Reset()
				tx.Statement.SQL.WriteString("SELECT 1")
			}); err != nil {
				t.Fatal(err)
			}
			db.Config.Dialector = cvelistLockTestDialector{db.Dialector}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			repo := NewCVEListComponentsRepository(db)
			rollback := errors.New("test rollback after all insert batches")
			err = repo.WithSyncLock(ctx, func(locked CVEListComponentsRepository) error {
				if locked.(*cveListComponentsRepository).db.Statement.ConnPool != lockConn {
					return errors.New("business operations lost the lock connection")
				}
				if _, _, err := locked.CountIDs(ctx, ""); err != nil {
					return err
				}
				if _, err := locked.ListIDs(ctx, "", 500); err != nil {
					return err
				}
				write := func(tx CVEListComponentsRepository) error {
					if _, err := tx.ListRecordStates(ctx, []string{id}, true); err != nil {
						return err
					}
					if _, err := tx.ListComponentKeys(ctx, []string{id}); err != nil {
						return err
					}
					items := make([]entity.VulnerabilityIntelligenceComponent, size)
					for i := range items {
						items[i] = entity.VulnerabilityIntelligenceComponent{VulnerabilityID: id, Source: "cvelist", ComponentKey: fmt.Sprintf("component-%d", i), Product: "Example"}
					}
					return tx.CreateComponents(ctx, items)
				}
				if err := locked.WithTransaction(ctx, func(tx CVEListComponentsRepository) error {
					if err := write(tx); err != nil {
						return err
					}
					return rollback
				}); !errors.Is(err, rollback) {
					return fmt.Errorf("expected forced rollback, got %v", err)
				}
				items, err := locked.ListComponents(ctx, id)
				if err != nil {
					return err
				}
				if len(items) != 0 {
					return fmt.Errorf("rollback left %d components", len(items))
				}
				if err := locked.WithTransaction(ctx, write); err != nil {
					return err
				}
				// Cleanup must still release the same connection's lock after cancellation.
				cancel()
				return ctx.Err()
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation after successful commit: %v", err)
			}
			if acquired != 1 || released != 1 {
				t.Fatalf("lock acquired=%d released=%d", acquired, released)
			}
			var count int64
			if err := db.Model(&entity.VulnerabilityIntelligenceComponent{}).Where("source = ?", "cvelist").Count(&count).Error; err != nil {
				t.Fatal(err)
			}
			if count != int64(size) {
				t.Fatalf("stored %d rows, want %d", count, size)
			}
		})
	}
}
