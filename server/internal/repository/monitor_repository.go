package repository

import (
	"ManScan/server/internal/model/entity"
	"context"
	"gorm.io/gorm"
)

// MonitorRepository reads aggregate screenshot metadata without loading image content.
type MonitorRepository interface {
	ScreenshotUsage(ctx context.Context) (bytes uint64, count uint64, err error)
}
type monitorRepository struct{ db *gorm.DB }

// NewMonitorRepository creates the read-only monitoring repository.
func NewMonitorRepository(db *gorm.DB) MonitorRepository { return &monitorRepository{db: db} }

// ScreenshotUsage counts original image bytes, not MySQL physical allocation or base64 bytes.
func (r *monitorRepository) ScreenshotUsage(ctx context.Context) (uint64, uint64, error) {
	var row struct {
		Bytes uint64
		Count uint64
	}
	err := r.db.WithContext(ctx).Model(&entity.AssetDomainScreenshot{}).Select("COALESCE(SUM(CASE WHEN image_size > 0 THEN image_size ELSE 0 END), 0) AS bytes, COUNT(*) AS count").Scan(&row).Error
	return row.Bytes, row.Count, err
}
