package repository

import (
	"context"

	"ManScan/server/internal/model/entity"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AssetConfigCenterSyncRepository 提供按小分类同步配置项的事务和批量 CRUD。
type AssetConfigCenterSyncRepository interface {
	WithTransaction(ctx context.Context, fn func(AssetConfigCenterSyncRepository) error) error
	ListBySmallCategory(ctx context.Context, category string) ([]entity.AssetConfigCenter, error)
	CreateBatch(ctx context.Context, items []entity.AssetConfigCenter) error
	UpdateCategoryStatus(ctx context.Context, category string, ids []int64, bigCategory, status string) error
	DeleteBySmallCategoryIDs(ctx context.Context, category string, ids []int64) (int64, error)
}

type assetConfigCenterSyncRepository struct {
	db *gorm.DB
}

// NewAssetConfigCenterSyncRepository 创建配置项批量同步仓储。
func NewAssetConfigCenterSyncRepository(db *gorm.DB) AssetConfigCenterSyncRepository {
	return &assetConfigCenterSyncRepository{db: db}
}

func (r *assetConfigCenterSyncRepository) WithTransaction(ctx context.Context, fn func(AssetConfigCenterSyncRepository) error) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		return fn(&assetConfigCenterSyncRepository{db: tx})
	})
}

func (r *assetConfigCenterSyncRepository) ListBySmallCategory(ctx context.Context, category string) ([]entity.AssetConfigCenter, error) {
	var items []entity.AssetConfigCenter
	err := r.db.WithContext(ctx).Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("small_category = ?", category).Order("id ASC").Find(&items).Error
	return items, err
}

func (r *assetConfigCenterSyncRepository) CreateBatch(ctx context.Context, items []entity.AssetConfigCenter) error {
	if len(items) == 0 {
		return nil
	}
	return r.db.WithContext(ctx).CreateInBatches(items, 100).Error
}

func (r *assetConfigCenterSyncRepository) UpdateCategoryStatus(ctx context.Context, category string, ids []int64, bigCategory, status string) error {
	for start := 0; start < len(ids); start += 500 {
		batch := ids[start:min(start+500, len(ids))]
		if err := r.db.WithContext(ctx).Model(&entity.AssetConfigCenter{}).
			Where("small_category = ? AND id IN ?", category, batch).
			Updates(map[string]interface{}{"big_category": bigCategory, "status": status}).Error; err != nil {
			return err
		}
	}
	return nil
}

func (r *assetConfigCenterSyncRepository) DeleteBySmallCategoryIDs(ctx context.Context, category string, ids []int64) (int64, error) {
	var deleted int64
	for start := 0; start < len(ids); start += 500 {
		batch := ids[start:min(start+500, len(ids))]
		result := r.db.WithContext(ctx).Where("small_category = ? AND id IN ?", category, batch).Delete(&entity.AssetConfigCenter{})
		if result.Error != nil {
			return 0, result.Error
		}
		deleted += result.RowsAffected
	}
	return deleted, nil
}
