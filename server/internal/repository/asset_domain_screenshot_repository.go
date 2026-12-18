package repository

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// AssetDomainScreenshotRepository persists screenshots and reads their history.
type AssetDomainScreenshotRepository interface {
	Migrate(ctx context.Context) error
	Create(ctx context.Context, item *entity.AssetDomainScreenshot) error
	FindByIDs(ctx context.Context, ids []int64) ([]AssetDomainScreenshotRecord, error)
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

// Create inserts new content or refreshes the latest capture time of identical content.
func (r *assetDomainScreenshotRepository) Create(ctx context.Context, item *entity.AssetDomainScreenshot) error {
	db := r.db.WithContext(ctx)
	// Preserve existing IDs and images without rewriting or deleting legacy history.
	legacyQuery := db.Select("id").Where("domain = ? AND dedup_key IS NULL", item.Domain)
	if db.Dialector.Name() == "mysql" {
		// Base64 is case sensitive, even if an older table uses a case-insensitive collation.
		legacyQuery = legacyQuery.Where("BINARY domain = ? AND BINARY image_base64 = ?", item.Domain, item.ImageBase64)
	} else {
		legacyQuery = legacyQuery.Where("image_base64 = ?", item.ImageBase64)
	}
	var stored entity.AssetDomainScreenshot
	err := legacyQuery.Order("id ASC").Take(&stored).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	// A slower concurrent capture must not move the last capture timestamp backwards.
	capturedAt := gorm.Expr("CASE WHEN captured_at < ? THEN ? ELSE captured_at END", item.CapturedAt, item.CapturedAt)
	if err == nil {
		if err := db.Model(&entity.AssetDomainScreenshot{}).Where("id = ?", stored.ID).UpdateColumn("captured_at", capturedAt).Error; err != nil {
			return err
		}
		if err := db.Select("id", "captured_at").First(&stored, stored.ID).Error; err != nil {
			return err
		}
		item.ID, item.CapturedAt, item.DedupKey = stored.ID, stored.CapturedAt, nil
		return nil
	}

	domainDigest := sha256.Sum256([]byte(item.Domain))
	imageDigest := sha256.Sum256([]byte(item.ImageBase64))
	var identity [sha256.Size * 2]byte
	copy(identity[:sha256.Size], domainDigest[:])
	copy(identity[sha256.Size:], imageDigest[:])
	digest := sha256.Sum256(identity[:])
	key := hex.EncodeToString(digest[:])
	record := *item
	record.ID, record.DedupKey = 0, &key
	if err := db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "dedup_key"}},
		DoUpdates: clause.Assignments(map[string]interface{}{"captured_at": capturedAt}),
	}).Create(&record).Error; err != nil {
		return err
	}
	// MySQL and SQLite differ in the ID returned by an upsert; read the stable ID explicitly.
	if err := db.Select("id", "captured_at").Where("dedup_key = ?", key).Take(&stored).Error; err != nil {
		return err
	}
	item.ID, item.CapturedAt, item.DedupKey = stored.ID, stored.CapturedAt, &key
	return nil
}

// FindByID reads the image content for one capture.
func (r *assetDomainScreenshotRepository) FindByID(ctx context.Context, id int64) (*AssetDomainScreenshotRecord, error) {
	var item AssetDomainScreenshotRecord
	if err := r.db.WithContext(ctx).First(&item, id).Error; err != nil {
		return nil, err
	}
	return &item, nil
}

// FindByIDs 在元数据通过大小校验后批量读取当前页图片。
func (r *assetDomainScreenshotRepository) FindByIDs(ctx context.Context, ids []int64) ([]AssetDomainScreenshotRecord, error) {
	records := make([]AssetDomainScreenshotRecord, 0, len(ids))
	if len(ids) == 0 {
		return records, nil
	}
	err := r.db.WithContext(ctx).Where("id IN ?", ids).Find(&records).Error
	return records, err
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
