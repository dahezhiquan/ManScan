package repository

import (
	"context"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"gorm.io/gorm"
)

// AssetDomainScreenshotRepository persists screenshots and reads their history.
type AssetDomainScreenshotRepository interface {
	Migrate(ctx context.Context) error
	Create(ctx context.Context, item *entity.AssetDomainScreenshot) error
	FindByID(ctx context.Context, id int64) (*AssetDomainScreenshotRecord, error)
	Latest(ctx context.Context, domain string) (*AssetDomainScreenshotRecord, error)
	List(ctx context.Context, domain string, page, pageSize int) (*dto.PageResult[AssetDomainScreenshotRecord], error)
}

// AssetDomainScreenshotRecord contains stored image data and capture metadata.
type AssetDomainScreenshotRecord = entity.AssetDomainScreenshot

type assetDomainScreenshotRepository struct{ db *gorm.DB }

// NewAssetDomainScreenshotRepository creates a database screenshot repository.
func NewAssetDomainScreenshotRepository(db *gorm.DB) AssetDomainScreenshotRepository {
	return &assetDomainScreenshotRepository{db: db}
}

// Migrate initializes only the screenshot table.
func (r *assetDomainScreenshotRepository) Migrate(ctx context.Context) error {
	db := r.db.WithContext(ctx)
	if db.Dialector.Name() == "mysql" {
		db = db.Set("gorm:table_options", "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin")
	}
	if err := db.AutoMigrate(&entity.AssetDomainScreenshot{}); err != nil {
		return err
	}
	// Earlier versions required a filename even though images now live only in MySQL.
	if db.Migrator().HasColumn(&entity.AssetDomainScreenshot{}, "file_name") {
		if err := db.Migrator().DropColumn(&entity.AssetDomainScreenshot{}, "file_name"); err != nil {
			return err
		}
	}
	if db.Migrator().HasTable(&entity.AssetDomain{}) && db.Migrator().HasColumn(&entity.AssetDomain{}, "screenshot_path") {
		return db.Migrator().DropColumn(&entity.AssetDomain{}, "screenshot_path")
	}
	return nil
}

// Create appends a capture without overwriting earlier screenshots.
func (r *assetDomainScreenshotRepository) Create(ctx context.Context, item *entity.AssetDomainScreenshot) error {
	return r.db.WithContext(ctx).Create(item).Error
}

// FindByID reads the image content for one capture.
func (r *assetDomainScreenshotRepository) FindByID(ctx context.Context, id int64) (*AssetDomainScreenshotRecord, error) {
	var item AssetDomainScreenshotRecord
	if err := r.db.WithContext(ctx).First(&item, id).Error; err != nil {
		return nil, err
	}
	return &item, nil
}

// Latest returns the newest capture with ID as a stable tie breaker.
func (r *assetDomainScreenshotRepository) Latest(ctx context.Context, domain string) (*AssetDomainScreenshotRecord, error) {
	var item AssetDomainScreenshotRecord
	if err := r.db.WithContext(ctx).Where("domain = ?", domain).Order("captured_at DESC, id DESC").First(&item).Error; err != nil {
		return nil, err
	}
	return &item, nil
}

// List reads metadata only, allowing the service to bound image memory before loading content.
func (r *assetDomainScreenshotRepository) List(ctx context.Context, domain string, page, pageSize int) (*dto.PageResult[AssetDomainScreenshotRecord], error) {
	query := r.db.WithContext(ctx).Model(&entity.AssetDomainScreenshot{}).Where("domain = ?", domain)
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, err
	}
	result := &dto.PageResult[AssetDomainScreenshotRecord]{Page: page, PageSize: pageSize, Total: int(total), Items: []AssetDomainScreenshotRecord{}}
	if total > 0 {
		result.TotalPages = (int(total)-1)/pageSize + 1
	}
	if page > result.TotalPages {
		return result, nil
	}
	if err := query.Omit("image_base64").Order("captured_at DESC, id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Find(&result.Items).Error; err != nil {
		return nil, err
	}
	return result, nil
}
