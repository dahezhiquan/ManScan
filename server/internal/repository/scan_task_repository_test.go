package repository

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestScanTaskRepositoryPersistsPreflightFingerprint(t *testing.T) {
	t.Parallel()

	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "preflight.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}, &entity.ScanTask{}); err != nil {
		t.Fatal(err)
	}
	repo := NewScanTaskRepository(db)
	for _, testCase := range []struct {
		name  string
		value *bool
		want  bool
	}{
		{name: "default", want: true},
		{name: "disabled", value: new(bool), want: false},
		{name: "enabled", value: new(true), want: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			task := &entity.ScanTask{TaskNo: testCase.name, Name: testCase.name, PreflightFingerprint: testCase.value}
			if err := repo.Create(context.Background(), task); err != nil {
				t.Fatal(err)
			}
			stored, err := repo.FindByID(context.Background(), task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if stored.PreflightFingerprint == nil || *stored.PreflightFingerprint != testCase.want {
				t.Fatalf("stored PreflightFingerprint = %v, want %v", stored.PreflightFingerprint, testCase.want)
			}
		})
	}
}

func TestScanTaskRepositoryPersistsNotifyOnStart(t *testing.T) {
	t.Parallel()

	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "notify.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}, &entity.ScanTask{}); err != nil {
		t.Fatal(err)
	}
	repo := NewScanTaskRepository(db)
	task := &entity.ScanTask{TaskNo: "notify-enabled", Name: "notify-enabled", NotifyOnStart: true}
	if err := repo.Create(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.FindByID(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.NotifyOnStart {
		t.Fatal("NotifyOnStart was not persisted")
	}
}

func TestScanTaskRepositoryPersistsFilterPandora(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "pandora.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}, &entity.ScanTask{}); err != nil {
		t.Fatal(err)
	}
	repo := NewScanTaskRepository(db)
	for _, enabled := range []bool{false, true} {
		task := &entity.ScanTask{TaskNo: "pandora-disabled", Name: "pandora", FilterPandora: enabled}
		if enabled {
			task.TaskNo = "pandora-enabled"
		}
		if err := repo.Create(context.Background(), task); err != nil {
			t.Fatal(err)
		}
		stored, err := repo.FindByID(context.Background(), task.ID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.FilterPandora != enabled {
			t.Fatalf("stored filter_pandora=%v, want %v", stored.FilterPandora, enabled)
		}
	}
}

func TestScanTaskRepositoryDeleteRemovesTaskAndResult(t *testing.T) {
	t.Parallel()

	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open() error = %v", err)
	}

	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}, &entity.ScanTask{}, &entity.ScanTaskResult{}); err != nil {
		t.Fatalf("AutoMigrate() error = %v", err)
	}

	startedAt := time.Date(2026, 8, 28, 10, 0, 0, 0, time.UTC)
	finishedAt := startedAt.Add(5 * time.Minute)
	if err := db.Create(&entity.ScanTask{
		ID:        1,
		TaskNo:    "task-1",
		Name:      "delete-task",
		Status:    "success",
		CreatedBy: "tester",
	}).Error; err != nil {
		t.Fatalf("Create task error = %v", err)
	}
	if err := db.Create(&entity.ScanTaskResult{
		TaskID:        1,
		TaskName:      "delete-task",
		CriticalCount: 1,
		CreatedAt:     &startedAt,
		FinishedAt:    &finishedAt,
	}).Error; err != nil {
		t.Fatalf("Create result error = %v", err)
	}

	repo := NewScanTaskRepository(db)
	deletedCount, err := repo.Delete(context.Background(), []int64{1})
	if err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if deletedCount != 1 {
		t.Fatalf("deletedCount = %d, want 1", deletedCount)
	}

	var task entity.ScanTask
	if err := db.First(&task, 1).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("task still exists or unexpected error: %v", err)
	}

	var result entity.ScanTaskResult
	if err := db.Where("task_id = ?", 1).First(&result).Error; !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("result still exists or unexpected error: %v", err)
	}
}

func TestScanTaskRepositoryStatsUsesPreClusterRequestTotal(t *testing.T) {
	t.Parallel()

	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "stats.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("gorm.Open() error = %v", err)
	}
	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}, &entity.ScanTask{}, &entity.ScanTaskResult{}); err != nil {
		t.Fatalf("AutoMigrate() error = %v", err)
	}

	tasks := []entity.ScanTask{
		{ID: 1, TaskNo: "task-1", Name: "clustered", Status: "success", CreatedBy: "tester"},
		{ID: 2, TaskNo: "task-2", Name: "legacy", Status: "success", CreatedBy: "tester"},
		{ID: 3, TaskNo: "failed", Name: "failed", Status: "failed", CreatedBy: "tester"},
	}
	if err := db.Create(&tasks).Error; err != nil {
		t.Fatalf("Create tasks error = %v", err)
	}
	results := []entity.ScanTaskResult{
		{TaskID: 1, TaskName: "clustered", TotalRequests: 60, PreClusterTotalRequests: 100, RealRequests: 45},
		{TaskID: 2, TaskName: "legacy", TotalRequests: 20, RealRequests: 5},
		{TaskID: 3, TaskName: "failed", TotalRequests: 100, PreClusterTotalRequests: 120, RealRequests: 10},
	}
	if err := db.Create(&results).Error; err != nil {
		t.Fatalf("Create results error = %v", err)
	}

	stats, err := NewScanTaskRepository(db).Stats(context.Background())
	if err != nil {
		t.Fatalf("Stats() error = %v", err)
	}
	if stats.Total != 3 || stats.Running != 0 {
		t.Fatalf("stats counts = %+v, want total 3 and running 0", stats)
	}
	if stats.SavedRequests != 70 {
		t.Fatalf("SavedRequests = %d, want 70", stats.SavedRequests)
	}
}

func TestScanTaskRepositoryStatsComparesTextRequestCountsNumerically(t *testing.T) {
	t.Parallel()

	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "text_stats.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}, &entity.ScanTask{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TABLE manscan_task_results (
		task_id INTEGER PRIMARY KEY,
		total_requests TEXT,
		pre_cluster_total_requests TEXT,
		real_requests TEXT
	)`).Error; err != nil {
		t.Fatal(err)
	}
	for _, task := range []entity.ScanTask{
		{ID: 463, TaskNo: "task-463", Name: "text-counts", Status: "success", CreatedBy: "tester"},
		{ID: 464, TaskNo: "task-464", Name: "legacy", Status: "success", CreatedBy: "tester"},
		{ID: 465, TaskNo: "task-465", Name: "failed", Status: "failed", CreatedBy: "tester"},
	} {
		if err := db.Create(&task).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, values := range []struct {
		taskID int64
		total  string
		pre    any
		real   string
	}{
		{463, "1774", "1774", "824"},
		{464, "20", nil, "5"},
		{465, "120", "120", "1"},
	} {
		if err := db.Exec(`INSERT INTO manscan_task_results
			(task_id, total_requests, pre_cluster_total_requests, real_requests) VALUES (?, ?, ?, ?)`,
			values.taskID, values.total, values.pre, values.real).Error; err != nil {
			t.Fatal(err)
		}
	}

	stats, err := NewScanTaskRepository(db).Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.SavedRequests != 965 {
		t.Fatalf("SavedRequests = %d, want 965", stats.SavedRequests)
	}
}

// 实时高危、实时清零和历史计数应共同参与分页，且不可跳过原有筛选。
func TestScanTaskRepositoryHighRiskPage(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "tasks.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.AutoMigrate(&entity.ScanTask{}, &entity.ScanTaskResult{}); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"one", "two", "three", "four", "five"} {
		task := entity.ScanTask{ID: int64(i + 1), TaskNo: name, Name: name, Status: "success"}
		if i == 4 {
			task.Status = "running"
		}
		if err = db.Create(&task).Error; err != nil {
			t.Fatal(err)
		}
	}
	results := []entity.ScanTaskResult{{TaskID: 1, HighCount: 1}, {TaskID: 2, CriticalCount: 1}, {TaskID: 3, MediumCount: 1}}
	if err = db.Create(&results).Error; err != nil {
		t.Fatal(err)
	}
	repo := NewScanTaskRepository(db)
	ordinary, err := repo.List(context.Background(), dto.ListScanTasksQuery{Page: 2, PageSize: 2})
	if err != nil || ordinary.Total != 5 || len(ordinary.Items) != 2 || ordinary.Items[0].ID != 3 || ordinary.Items[1].CriticalCount != 1 {
		t.Fatalf("unfiltered page=%+v err=%v", ordinary, err)
	}
	persisted, err := repo.ListHighRisk(context.Background(), dto.ListScanTasksQuery{}, nil)
	if err != nil || persisted.Total != 2 || len(persisted.Items) != 2 || persisted.Items[0].ID != 2 {
		t.Fatalf("persisted page=%+v err=%v", persisted, err)
	}
	for i, id := range []int64{4, 1, 0} {
		page, err := repo.ListHighRisk(context.Background(), dto.ListScanTasksQuery{Page: i + 1, PageSize: 1, Statuses: []string{"success"}}, map[int64]bool{2: false, 4: true, 5: true})
		if err != nil || page.Total != 2 || page.TotalPages != 2 || (id == 0 && len(page.Items) != 0) || (id != 0 && (len(page.Items) != 1 || page.Items[0].ID != id)) {
			t.Fatalf("page=%+v err=%v", page, err)
		}
	}
}
