package repository

import (
	"context"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"gorm.io/gorm"
)

// ScanReportTaskRepository persists export jobs and fences workers with renewable leases.
type ScanReportTaskRepository interface {
	Migrate(context.Context) error
	Create(context.Context, *entity.ScanReportTask) error
	FindByID(context.Context, string) (*entity.ScanReportTask, error)
	List(context.Context, dto.ListScanReportTasksQuery) (*dto.PageResult[entity.ScanReportTask], error)
	ClaimNext(context.Context, string, time.Time) (*entity.ScanReportTask, error)
	Renew(context.Context, string, string, time.Time) error
	Finish(context.Context, string, string, string, string, string, string) error
	BeginDelete(context.Context, string) error
	Delete(context.Context, string) error
	ListDeleting(context.Context) ([]entity.ScanReportTask, error)
}

type scanReportTaskRepository struct{ db *gorm.DB }

// NewScanReportTaskRepository constructs the report queue repository.
func NewScanReportTaskRepository(db *gorm.DB) ScanReportTaskRepository {
	return &scanReportTaskRepository{db: db}
}

// Migrate creates only the new report export table.
func (r *scanReportTaskRepository) Migrate(ctx context.Context) error {
	db := r.db.WithContext(ctx)
	if db.Dialector.Name() == "mysql" {
		db = db.Set("gorm:table_options", "ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")
	}
	return db.AutoMigrate(&entity.ScanReportTask{})
}

// Create inserts the initial queued record.
func (r *scanReportTaskRepository) Create(ctx context.Context, task *entity.ScanReportTask) error {
	return r.db.WithContext(ctx).Create(task).Error
}

// FindByID loads a report including its internal file and lease metadata.
func (r *scanReportTaskRepository) FindByID(ctx context.Context, id string) (*entity.ScanReportTask, error) {
	var task entity.ScanReportTask
	if err := r.db.WithContext(ctx).Where("id = ?", id).First(&task).Error; err != nil {
		return nil, err
	}
	return &task, nil
}

// List returns filtered reports in descending creation order.
func (r *scanReportTaskRepository) List(ctx context.Context, query dto.ListScanReportTasksQuery) (*dto.PageResult[entity.ScanReportTask], error) {
	db := r.db.WithContext(ctx).Model(&entity.ScanReportTask{})
	if query.ScanTaskID > 0 {
		db = db.Where("scan_task_id = ?", query.ScanTaskID)
	}
	if query.TaskName != "" {
		db = db.Where("task_name LIKE ?", "%"+query.TaskName+"%")
	}
	if query.Status != "" {
		db = db.Where("status = ?", query.Status)
	}
	var total int64
	if err := db.Count(&total).Error; err != nil {
		return nil, err
	}
	items := make([]entity.ScanReportTask, 0)
	if err := db.Order("created_at DESC").Order("id DESC").Offset((query.Page - 1) * query.PageSize).Limit(query.PageSize).Find(&items).Error; err != nil {
		return nil, err
	}
	return &dto.PageResult[entity.ScanReportTask]{Page: query.Page, PageSize: query.PageSize, Total: int(total), TotalPages: int((total + int64(query.PageSize) - 1) / int64(query.PageSize)), Items: items}, nil
}

// ClaimNext atomically claims queued work or replaces an expired worker lease.
func (r *scanReportTaskRepository) ClaimNext(ctx context.Context, token string, now time.Time) (*entity.ScanReportTask, error) {
	const eligible = "status = ? OR (status = ? AND (lease_until IS NULL OR lease_until < ?))"
	for attempt := 0; attempt < 4; attempt++ {
		var task entity.ScanReportTask
		if err := r.db.WithContext(ctx).Where(eligible, "queued", "running", now).Order("created_at ASC").Order("id ASC").First(&task).Error; err != nil {
			return nil, err
		}
		until := now.Add(45 * time.Second)
		result := r.db.WithContext(ctx).Model(&entity.ScanReportTask{}).Where("id = ?", task.ID).Where(eligible, "queued", "running", now).
			Updates(map[string]any{"status": "running", "lease_token": token, "lease_until": until, "error_message": "", "finished_at": nil, "download_url": "", "output_file_name": ""})
		if result.Error != nil {
			return nil, result.Error
		}
		if result.RowsAffected == 1 {
			task.Status, task.LeaseToken, task.LeaseUntil = "running", token, &until
			return &task, nil
		}
	}
	return nil, gorm.ErrRecordNotFound
}

// Renew extends an unexpired lease owned by the caller.
func (r *scanReportTaskRepository) Renew(ctx context.Context, id, token string, now time.Time) error {
	result := r.db.WithContext(ctx).Model(&entity.ScanReportTask{}).Where("id = ? AND status = ? AND lease_token = ? AND lease_until > ?", id, "running", token, now).
		Update("lease_until", now.Add(45*time.Second))
	return reportTaskUpdateError(result)
}

// Finish publishes the result only while this worker still owns the job.
func (r *scanReportTaskRepository) Finish(ctx context.Context, id, token, status, output, url, message string) error {
	now := time.Now()
	result := r.db.WithContext(ctx).Model(&entity.ScanReportTask{}).Where("id = ? AND status = ? AND lease_token = ? AND lease_until > ?", id, "running", token, now).
		Updates(map[string]any{"status": status, "output_file_name": output, "download_url": url, "error_message": message, "finished_at": now, "lease_token": "", "lease_until": nil})
	return reportTaskUpdateError(result)
}

// BeginDelete revokes the lease before filesystem removal, so stale workers cannot publish.
func (r *scanReportTaskRepository) BeginDelete(ctx context.Context, id string) error {
	result := r.db.WithContext(ctx).Model(&entity.ScanReportTask{}).Where("id = ? AND status <> ?", id, "deleting").
		Updates(map[string]any{"status": "deleting", "lease_token": "", "lease_until": nil, "download_url": ""})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		_, err := r.FindByID(ctx, id)
		return err
	}
	return nil
}

// Delete removes only rows already fenced for deletion; concurrent cleanup is idempotent.
func (r *scanReportTaskRepository) Delete(ctx context.Context, id string) error {
	return r.db.WithContext(ctx).Where("id = ? AND status = ?", id, "deleting").Delete(&entity.ScanReportTask{}).Error
}

// ListDeleting returns a bounded batch of durable cleanup requests.
func (r *scanReportTaskRepository) ListDeleting(ctx context.Context) ([]entity.ScanReportTask, error) {
	items := make([]entity.ScanReportTask, 0)
	err := r.db.WithContext(ctx).Where("status = ?", "deleting").Order("created_at ASC").Limit(100).Find(&items).Error
	return items, err
}

func reportTaskUpdateError(result *gorm.DB) error {
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return gorm.ErrRecordNotFound
	}
	return nil
}
