package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"ManScan/server/internal/model/entity"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// CVEListComponentsRepository 提供组件同步所需的游标查询、锁和 CRUD。
type CVEListComponentsRepository interface {
	WithSyncLock(context.Context, func(CVEListComponentsRepository) error) error
	WithTransaction(context.Context, func(CVEListComponentsRepository) error) error
	ListIDs(context.Context, string, int) ([]string, error)
	CountIDs(context.Context, string) (int64, int64, error)
	LockRecords(context.Context, string) ([]entity.VulnerabilityIntelligenceRecord, error)
	ListComponents(context.Context, string) ([]entity.VulnerabilityIntelligenceComponent, error)
	CreateComponents(context.Context, []entity.VulnerabilityIntelligenceComponent) error
	DeleteComponents(context.Context, string, []int64) (int64, error)
	MarkRejected(context.Context, string) error
	ListRecordStates(context.Context, []string, bool) ([]entity.VulnerabilityIntelligenceRecord, error)
	ListComponentKeys(context.Context, []string) ([]entity.VulnerabilityIntelligenceComponent, error)
	DeleteComponentIDs(context.Context, []int64) (int64, error)
	MarkRejectedIDs(context.Context, []string) error
}

type cveListComponentsRepository struct{ db *gorm.DB }

// NewCVEListComponentsRepository 创建 cvelist 组件同步仓储。
func NewCVEListComponentsRepository(db *gorm.DB) CVEListComponentsRepository {
	return &cveListComponentsRepository{db: db}
}

func (r *cveListComponentsRepository) WithSyncLock(ctx context.Context, fn func(CVEListComponentsRepository) error) error {
	if r.db.Dialector.Name() != "mysql" {
		return fn(r)
	}
	// A dedicated connection keeps the named lock across transactions and releases it
	// even when the task context is cancelled. Different task IDs share this lock.
	return r.db.WithContext(ctx).Connection(func(conn *gorm.DB) (err error) {
		var acquired int
		const lockName = "CONCAT('manscan:cvelist:', LEFT(SHA2(DATABASE(), 256), 32))"
		// Keep lock SQL on this connection but isolate its statement: Scan into an int
		// otherwise leaks into later CreateInBatches nested transactions (>100 rows).
		if err = conn.Session(&gorm.Session{NewDB: true}).Raw("SELECT GET_LOCK(" + lockName + ", 0)").Scan(&acquired).Error; err != nil {
			return err
		}
		if acquired != 1 {
			return errors.New("已有 cvelist 组件同步正在执行")
		}
		defer func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var released int
			releaseErr := conn.Session(&gorm.Session{NewDB: true, Context: cleanup}).Raw("SELECT RELEASE_LOCK(" + lockName + ")").Scan(&released).Error
			if releaseErr != nil {
				err = errors.Join(err, fmt.Errorf("释放 cvelist 同步锁失败: %w", releaseErr))
			}
			if releaseErr == nil && released != 1 {
				err = errors.Join(err, errors.New("cvelist 同步锁未释放"))
			}
		}()
		return fn(&cveListComponentsRepository{db: conn})
	})
}

func (r *cveListComponentsRepository) WithTransaction(ctx context.Context, fn func(CVEListComponentsRepository) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error { return fn(&cveListComponentsRepository{db: tx}) })
}

func (r *cveListComponentsRepository) ListIDs(ctx context.Context, after string, limit int) ([]string, error) {
	var ids []string
	err := r.eligibleIDs(ctx, after).
		Order("vulnerability_id ASC").Limit(limit).Pluck("vulnerability_id", &ids).Error
	return ids, err
}

func (r *cveListComponentsRepository) eligibleIDs(ctx context.Context, after string) *gorm.DB {
	return r.db.WithContext(ctx).Model(&entity.VulnerabilityIntelligenceRecord{}).
		Select("vulnerability_id").
		Where("vulnerability_id LIKE ? AND vulnerability_id > ?", "CVE-%", after).
		Group("vulnerability_id").
		Having("SUM(CASE WHEN LOWER(TRIM(vuln_status)) = ? THEN 1 ELSE 0 END) = 0", "rejected")
}

// CountIDs 使用与分页一致的去重和过滤条件，统计总量及游标后的剩余量。
func (r *cveListComponentsRepository) CountIDs(ctx context.Context, after string) (int64, int64, error) {
	var counts struct{ Total, Remaining int64 }
	err := r.db.WithContext(ctx).Table("(?) AS eligible_cves", r.eligibleIDs(ctx, "")).
		Select("COUNT(*) AS total, COALESCE(SUM(CASE WHEN vulnerability_id > ? THEN 1 ELSE 0 END), 0) AS remaining", after).
		Scan(&counts).Error
	return counts.Total, counts.Remaining, err
}

func (r *cveListComponentsRepository) LockRecords(ctx context.Context, id string) ([]entity.VulnerabilityIntelligenceRecord, error) {
	var records []entity.VulnerabilityIntelligenceRecord
	err := r.db.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("vulnerability_id = ?", id).Order("id ASC").Find(&records).Error
	return records, err
}

func (r *cveListComponentsRepository) ListComponents(ctx context.Context, id string) ([]entity.VulnerabilityIntelligenceComponent, error) {
	var items []entity.VulnerabilityIntelligenceComponent
	err := r.db.WithContext(ctx).Where("vulnerability_id = ? AND source = ?", id, "cvelist").Find(&items).Error
	return items, err
}

func (r *cveListComponentsRepository) CreateComponents(ctx context.Context, items []entity.VulnerabilityIntelligenceComponent) error {
	if len(items) == 0 {
		return nil
	}
	result := r.db.WithContext(ctx).CreateInBatches(items, 100)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != int64(len(items)) {
		return fmt.Errorf("组件写入数量不一致：预期 %d，实际 %d", len(items), result.RowsAffected)
	}
	return nil
}

// ListRecordStates 批量读取判定资格所需字段；事务写入前按固定顺序加锁。
func (r *cveListComponentsRepository) ListRecordStates(ctx context.Context, ids []string, lock bool) ([]entity.VulnerabilityIntelligenceRecord, error) {
	var records []entity.VulnerabilityIntelligenceRecord
	if len(ids) == 0 {
		return records, nil
	}
	query := r.db.WithContext(ctx).Select("id", "vulnerability_id", "vuln_status").Where("vulnerability_id IN ?", ids).Order("id ASC")
	if lock {
		query = query.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	err := query.Find(&records).Error
	return records, err
}

// ListComponentKeys 仅加载同步比较需要的键，避免读取已有 JSON 大字段。
func (r *cveListComponentsRepository) ListComponentKeys(ctx context.Context, ids []string) ([]entity.VulnerabilityIntelligenceComponent, error) {
	var items []entity.VulnerabilityIntelligenceComponent
	if len(ids) == 0 {
		return items, nil
	}
	err := r.db.WithContext(ctx).Select("id", "vulnerability_id", "component_key").Where("vulnerability_id IN ? AND source = ?", ids, "cvelist").Find(&items).Error
	return items, err
}

// DeleteComponentIDs 仅删除本事务比较得到的 cvelist 组件，不影响其他来源。
func (r *cveListComponentsRepository) DeleteComponentIDs(ctx context.Context, ids []int64) (int64, error) {
	var deleted int64
	for start := 0; start < len(ids); start += 500 {
		result := r.db.WithContext(ctx).Where("source = ? AND id IN ?", "cvelist", ids[start:min(start+500, len(ids))]).Delete(&entity.VulnerabilityIntelligenceComponent{})
		if result.Error != nil {
			return deleted, result.Error
		}
		deleted += result.RowsAffected
	}
	return deleted, nil
}

// MarkRejectedIDs 批量标记 CNA 声明已撤销的 CVE。
func (r *cveListComponentsRepository) MarkRejectedIDs(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return r.db.WithContext(ctx).Model(&entity.VulnerabilityIntelligenceRecord{}).Where("vulnerability_id IN ?", ids).Update("vuln_status", "rejected").Error
}

func (r *cveListComponentsRepository) DeleteComponents(ctx context.Context, id string, ids []int64) (int64, error) {
	var deleted int64
	for start := 0; start < len(ids); start += 500 {
		result := r.db.WithContext(ctx).Where("vulnerability_id = ? AND source = ? AND id IN ?", id, "cvelist", ids[start:min(start+500, len(ids))]).Delete(&entity.VulnerabilityIntelligenceComponent{})
		if result.Error != nil {
			return deleted, result.Error
		}
		deleted += result.RowsAffected
	}
	return deleted, nil
}

func (r *cveListComponentsRepository) MarkRejected(ctx context.Context, id string) error {
	return r.db.WithContext(ctx).Model(&entity.VulnerabilityIntelligenceRecord{}).
		Where("vulnerability_id = ?", id).Update("vuln_status", "rejected").Error
}
