package repository

import (
	"context"
	"errors"
	"strings"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type ScanTaskRepository interface {
	Create(ctx context.Context, task *entity.ScanTask) error
	FindByID(ctx context.Context, taskID int64) (*entity.ScanTask, error)
	FindByIDs(ctx context.Context, taskIDs []int64) ([]entity.ScanTask, error)
	List(ctx context.Context, query dto.ListScanTasksQuery) (*dto.PageResult[dto.ScanTaskListItem], error)
	ListNameOptions(ctx context.Context, query dto.ListScanTaskNameOptionsQuery) (*dto.PageResult[dto.ScanTaskNameOption], error)
	ListHighRisk(ctx context.Context, query dto.ListScanTasksQuery, live map[int64]bool) (*dto.PageResult[dto.ScanTaskListItem], error)
	Stats(ctx context.Context) (*dto.ScanTaskStats, error)
	FindResultByTaskID(ctx context.Context, taskID int64) (*entity.ScanTaskResult, error)
	ListReportFindings(ctx context.Context, taskID int64) ([]ScanReportFinding, error)
	Delete(ctx context.Context, taskIDs []int64) (int64, error)
	PrepareForResume(ctx context.Context, taskID int64) error
	UpdateStatus(ctx context.Context, taskID int64, status string, startedAt, finishedAt *time.Time) error
	UpsertResult(ctx context.Context, result *entity.ScanTaskResult) error
}

type scanTaskRepository struct {
	db *gorm.DB
}

// MigrateScanTaskResolvedIPPolicy adds only the new task option, defaulting existing tasks to false.
func MigrateScanTaskResolvedIPPolicy(ctx context.Context, db *gorm.DB) error {
	db = db.WithContext(ctx)
	if db.Migrator().HasColumn(&entity.ScanTask{}, "BlockResolvedIPs") {
		return nil
	}
	return db.Migrator().AddColumn(&entity.ScanTask{}, "BlockResolvedIPs")
}

func NewScanTaskRepository(db *gorm.DB) ScanTaskRepository {
	return &scanTaskRepository{db: db}
}

func (r *scanTaskRepository) Create(ctx context.Context, task *entity.ScanTask) error {
	if task == nil {
		return errors.New("scan task is nil")
	}
	return r.db.WithContext(ctx).Create(task).Error
}

func (r *scanTaskRepository) FindByID(ctx context.Context, taskID int64) (*entity.ScanTask, error) {
	var task entity.ScanTask
	if err := r.db.WithContext(ctx).Preload("PortScan").First(&task, taskID).Error; err != nil {
		return nil, err
	}
	return &task, nil
}

func (r *scanTaskRepository) FindByIDs(ctx context.Context, taskIDs []int64) ([]entity.ScanTask, error) {
	tasks := make([]entity.ScanTask, 0, len(taskIDs))
	if len(taskIDs) == 0 {
		return tasks, nil
	}
	if err := r.db.WithContext(ctx).
		Where("id IN ?", taskIDs).
		Order("id ASC").
		Find(&tasks).Error; err != nil {
		return nil, err
	}
	if len(tasks) != len(taskIDs) {
		return nil, gorm.ErrRecordNotFound
	}
	return tasks, nil
}

func (r *scanTaskRepository) List(ctx context.Context, query dto.ListScanTasksQuery) (*dto.PageResult[dto.ScanTaskListItem], error) {
	return r.listPage(ctx, query, nil)
}

// ListHighRisk 使用同一批实时计数覆盖数据库状态，确保总数和分页采用相同条件。
func (r *scanTaskRepository) ListHighRisk(ctx context.Context, query dto.ListScanTasksQuery, live map[int64]bool) (*dto.PageResult[dto.ScanTaskListItem], error) {
	if live == nil {
		live = map[int64]bool{}
	}
	return r.listPage(ctx, query, live)
}

const taskResultJoin = "LEFT JOIN manscan_task_results AS r ON r.task_id = t.id"

func (r *scanTaskRepository) listPage(ctx context.Context, query dto.ListScanTasksQuery, live map[int64]bool) (*dto.PageResult[dto.ScanTaskListItem], error) {
	page := query.Page
	if page <= 0 {
		page = 1
	}
	pageSize := query.PageSize
	if pageSize <= 0 {
		pageSize = 10
	}

	base := r.applyListFilters(r.db.WithContext(ctx).Table("manscan_scan_tasks AS t"), query)
	if live != nil {
		var include, exclude []int64
		for id, high := range live {
			if high {
				include = append(include, id)
			} else {
				exclude = append(exclude, id)
			}
		}
		base = base.Joins(taskResultJoin)
		const persisted = "r.critical_count > 0 OR r.high_count > 0"
		if len(include) > 0 {
			base = base.Where("("+persisted+" OR t.id IN ?)", include)
		} else {
			base = base.Where("(" + persisted + ")")
		}
		if len(exclude) > 0 {
			base = base.Where("t.id NOT IN ?", exclude)
		}
	}
	var total int64
	if err := base.Session(&gorm.Session{}).Count(&total).Error; err != nil {
		return nil, err
	}
	result := &dto.PageResult[dto.ScanTaskListItem]{Page: page, PageSize: pageSize, Total: int(total), Items: []dto.ScanTaskListItem{}}
	if total > 0 {
		result.TotalPages = (int(total)-1)/pageSize + 1
	}
	if page > result.TotalPages {
		return result, nil
	}
	if live == nil {
		base = base.Joins(taskResultJoin)
	}
	err := base.Select(taskListColumns).Order("t.id DESC").Offset((page - 1) * pageSize).Limit(pageSize).Scan(&result.Items).Error
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *scanTaskRepository) ListNameOptions(ctx context.Context, query dto.ListScanTaskNameOptionsQuery) (*dto.PageResult[dto.ScanTaskNameOption], error) {
	page := query.Page
	if page <= 0 {
		page = 1
	}
	pageSize := query.PageSize
	if pageSize <= 0 {
		pageSize = 20
	}

	countQuery := r.applyNameOptionFilters(r.db.WithContext(ctx).Table("manscan_scan_tasks AS t"), query)
	var total int64
	if err := countQuery.Distinct("t.name").Count(&total).Error; err != nil {
		return nil, err
	}

	items := make([]dto.ScanTaskNameOption, 0)
	dataQuery := r.applyNameOptionFilters(r.db.WithContext(ctx).Table("manscan_scan_tasks AS t"), query).
		Select("t.name AS name, MAX(t.id) AS latest_id").
		Group("t.name").
		Order("latest_id DESC").
		Offset((page - 1) * pageSize).
		Limit(pageSize)
	if err := dataQuery.Scan(&items).Error; err != nil {
		return nil, err
	}

	totalPages := 0
	if total > 0 {
		totalPages = int((total + int64(pageSize) - 1) / int64(pageSize))
	}

	return &dto.PageResult[dto.ScanTaskNameOption]{
		Page:       page,
		PageSize:   pageSize,
		Total:      int(total),
		TotalPages: totalPages,
		Items:      items,
	}, nil
}

func (r *scanTaskRepository) Stats(ctx context.Context) (*dto.ScanTaskStats, error) {
	var stats dto.ScanTaskStats
	err := r.db.WithContext(ctx).Table("manscan_scan_tasks AS t").
		Select(`
			COUNT(*) AS total,
			SUM(CASE WHEN t.status = 'running' THEN 1 ELSE 0 END) AS running,
			COALESCE(SUM(CASE
				WHEN t.status = 'success'
					AND COALESCE(NULLIF(CAST(r.pre_cluster_total_requests AS UNSIGNED), 0), CAST(r.total_requests AS UNSIGNED), 0) > COALESCE(CAST(r.real_requests AS UNSIGNED), 0)
					THEN COALESCE(NULLIF(CAST(r.pre_cluster_total_requests AS UNSIGNED), 0), CAST(r.total_requests AS UNSIGNED), 0) - COALESCE(CAST(r.real_requests AS UNSIGNED), 0)
				ELSE 0
			END), 0) AS saved_requests
		`).
		Joins("LEFT JOIN manscan_task_results AS r ON r.task_id = t.id").
		Scan(&stats).Error
	if err != nil {
		return nil, err
	}
	return &stats, nil
}

func (r *scanTaskRepository) FindResultByTaskID(ctx context.Context, taskID int64) (*entity.ScanTaskResult, error) {
	var result entity.ScanTaskResult
	if err := r.db.WithContext(ctx).Where("task_id = ?", taskID).First(&result).Error; err != nil {
		return nil, err
	}
	return &result, nil
}

func (r *scanTaskRepository) Delete(ctx context.Context, taskIDs []int64) (int64, error) {
	if len(taskIDs) == 0 {
		return 0, nil
	}

	var deletedCount int64
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existingCount int64
		if err := tx.Model(&entity.ScanTask{}).
			Where("id IN ?", taskIDs).
			Count(&existingCount).Error; err != nil {
			return err
		}
		if existingCount != int64(len(taskIDs)) {
			return gorm.ErrRecordNotFound
		}

		if err := tx.Where("task_id IN ?", taskIDs).Delete(&entity.ScanTaskResult{}).Error; err != nil {
			return err
		}
		if err := tx.Where("task_id IN ?", taskIDs).Delete(&entity.ScanTaskPortScan{}).Error; err != nil {
			return err
		}

		result := tx.Where("id IN ?", taskIDs).Delete(&entity.ScanTask{})
		if result.Error != nil {
			return result.Error
		}
		deletedCount = existingCount
		return nil
	})
	if err != nil {
		return 0, err
	}
	return deletedCount, nil
}

func (r *scanTaskRepository) PrepareForResume(ctx context.Context, taskID int64) error {
	result := r.db.WithContext(ctx).
		Model(&entity.ScanTask{}).
		Where("id = ? AND status = ?", taskID, "paused").
		Updates(map[string]interface{}{
			"status":      "running",
			"finished_at": nil,
		})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func (r *scanTaskRepository) UpdateStatus(ctx context.Context, taskID int64, status string, startedAt, finishedAt *time.Time) error {
	updates := map[string]interface{}{
		"status": status,
	}
	if startedAt != nil {
		updates["started_at"] = *startedAt
	}
	if finishedAt != nil {
		updates["finished_at"] = *finishedAt
	}
	return r.db.WithContext(ctx).Model(&entity.ScanTask{}).Where("id = ?", taskID).Updates(updates).Error
}

func (r *scanTaskRepository) UpsertResult(ctx context.Context, result *entity.ScanTaskResult) error {
	if result == nil {
		return errors.New("scan task result is nil")
	}
	return r.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns: []clause.Column{{Name: "task_id"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"task_name",
			"critical_count",
			"high_count",
			"medium_count",
			"low_count",
			"info_count",
			"tech_count",
			"plugin_count",
			"target_count",
			"total_requests",
			"pre_cluster_total_requests",
			"real_requests",
			"finished_at",
		}),
	}).Create(result).Error
}

func (r *scanTaskRepository) applyListFilters(db *gorm.DB, query dto.ListScanTasksQuery) *gorm.DB {
	if keyword := strings.TrimSpace(query.Keyword); keyword != "" {
		like := "%" + keyword + "%"
		db = db.Where(
			"(t.name LIKE ? OR t.task_no LIKE ? OR t.created_by LIKE ? OR t.description LIKE ?)",
			like,
			like,
			like,
			like,
		)
	}
	if len(query.Statuses) > 0 {
		db = db.Where("t.status IN ?", query.Statuses)
	}
	if len(query.ScanStrategies) > 0 {
		db = db.Where("t.scan_strategy IN ?", query.ScanStrategies)
	}
	if createdBy := strings.TrimSpace(query.CreatedBy); createdBy != "" {
		db = db.Where("t.created_by = ?", createdBy)
	}
	return db
}

func (r *scanTaskRepository) applyNameOptionFilters(db *gorm.DB, query dto.ListScanTaskNameOptionsQuery) *gorm.DB {
	db = db.Where("TRIM(t.name) <> ''")

	if keyword := strings.TrimSpace(query.Keyword); keyword != "" {
		db = db.Where("t.name LIKE ?", "%"+keyword+"%")
	}

	return db
}

const taskListColumns = `
	t.id,
	t.task_no,
	t.name,
	COALESCE(t.description, '') AS description,
	t.status,
	t.created_by,
	COALESCE(t.scan_strategy, 'auto') AS scan_strategy,
	t.started_at,
	t.finished_at,
	COALESCE(r.critical_count, 0) AS critical_count,
	COALESCE(r.high_count, 0) AS high_count,
	COALESCE(r.medium_count, 0) AS medium_count,
	COALESCE(r.low_count, 0) AS low_count,
	COALESCE(r.info_count, 0) AS info_count,
	COALESCE(r.tech_count, 0) AS tech_count,
	COALESCE(r.plugin_count, 0) AS plugin_count,
	COALESCE(r.target_count, 0) AS target_count,
	COALESCE(r.total_requests, 0) AS total_requests,
	COALESCE(NULLIF(r.pre_cluster_total_requests, 0), r.total_requests, 0) AS pre_cluster_total_requests,
	COALESCE(r.real_requests, 0) AS real_requests
`
