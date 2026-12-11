package repository

import (
	"context"
	"time"

	"ManScan/server/internal/model/entity"
	"gorm.io/gorm"
)

// MonitorHistoryRepository persists snapshots and supports bounded history reads/deletes.
type MonitorHistoryRepository interface {
	Create(ctx context.Context, snapshot *entity.MonitorMetricSnapshot) error
	List(ctx context.Context, instance string, start, end time.Time, beforeID uint64, limit int) ([]entity.MonitorMetricSnapshot, error)
	DeleteBefore(ctx context.Context, cutoff time.Time, limit int) (int64, error)
}

type monitorHistoryRepository struct{ db *gorm.DB }

// NewMonitorHistoryRepository injects the application's database connection.
func NewMonitorHistoryRepository(db *gorm.DB) MonitorHistoryRepository {
	return &monitorHistoryRepository{db: db}
}

// Create writes a single sample.
func (r *monitorHistoryRepository) Create(ctx context.Context, snapshot *entity.MonitorMetricSnapshot) error {
	return r.db.WithContext(ctx).Create(snapshot).Error
}

// List returns newest inserted samples first within the selected instance and time window.
func (r *monitorHistoryRepository) List(ctx context.Context, instance string, start, end time.Time, beforeID uint64, limit int) ([]entity.MonitorMetricSnapshot, error) {
	rows := []entity.MonitorMetricSnapshot{}
	query := r.db.WithContext(ctx).Where("instance_id = ? AND collected_at >= ? AND collected_at < ?", instance, start, end)
	if beforeID != 0 {
		query = query.Where("id < ?", beforeID)
	}
	err := query.Order("id DESC").Limit(limit).Find(&rows).Error
	return rows, err
}

// DeleteBefore removes a bounded batch across all instances, including retired instances.
func (r *monitorHistoryRepository) DeleteBefore(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	var ids []uint64
	if err := r.db.WithContext(ctx).Model(&entity.MonitorMetricSnapshot{}).Where("collected_at < ?", cutoff).
		Order("collected_at ASC").Limit(limit).Pluck("id", &ids).Error; err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	result := r.db.WithContext(ctx).Where("id IN ? AND collected_at < ?", ids, cutoff).Delete(&entity.MonitorMetricSnapshot{})
	return result.RowsAffected, result.Error
}
