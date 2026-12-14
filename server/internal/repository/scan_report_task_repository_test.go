package repository

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func reportTaskTestRepository(t *testing.T) ScanReportTaskRepository {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "reports.sqlite")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Error(err)
		}
	})
	repo := NewScanReportTaskRepository(db)
	if err := repo.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return repo
}

func TestScanReportTaskRepositoryLeaseAndDeletion(t *testing.T) {
	ctx := context.Background()
	repo := reportTaskTestRepository(t)
	task := &entity.ScanReportTask{ID: fmt.Sprintf("%032x", 1), ScanTaskID: 42, TaskName: "示例任务", Status: "queued"}
	if err := repo.Create(ctx, task); err != nil {
		t.Fatal(err)
	}
	if task.CreatedAt.IsZero() {
		t.Fatal("creation time missing")
	}
	old, err := repo.ClaimNext(ctx, "old", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	current, err := repo.ClaimNext(ctx, "new", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if old.ID != current.ID {
		t.Fatal("expired work was not recovered")
	}
	if err := repo.Renew(ctx, task.ID, "old", time.Now()); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("stale renewal: %v", err)
	}
	if err := repo.Finish(ctx, task.ID, "old", "completed", "old.docx", "/old", ""); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("stale publication: %v", err)
	}
	if err := repo.Renew(ctx, task.ID, "new", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := repo.BeginDelete(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := repo.Finish(ctx, task.ID, "new", "completed", "new.docx", "/new", ""); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("deleted work published: %v", err)
	}
	if _, err := repo.ClaimNext(ctx, "other", time.Now()); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("deleting work claimed: %v", err)
	}
	deleting, err := repo.ListDeleting(ctx)
	if err != nil || len(deleting) != 1 {
		t.Fatalf("cleanup queue: %v %v", deleting, err)
	}
	if err := repo.Delete(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.FindByID(ctx, task.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("record survived deletion: %v", err)
	}
}

func TestScanReportTaskRepositoryExclusiveClaim(t *testing.T) {
	ctx := context.Background()
	repo := reportTaskTestRepository(t)
	if err := repo.Create(ctx, &entity.ScanReportTask{ID: fmt.Sprintf("%032x", 1), Status: "queued"}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, token := range []string{"first", "second"} {
		wg.Add(1)
		go func(token string) { defer wg.Done(); _, err := repo.ClaimNext(ctx, token, time.Now()); results <- err }(token)
	}
	wg.Wait()
	close(results)
	claims := 0
	for err := range results {
		if err == nil {
			claims++
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			t.Fatal(err)
		}
	}
	if claims != 1 {
		t.Fatalf("claimed %d times", claims)
	}
}

func TestScanReportTaskRepositoryListsPersistedMetadata(t *testing.T) {
	ctx := context.Background()
	repo := reportTaskTestRepository(t)
	for i := 1; i <= 3; i++ {
		task := &entity.ScanReportTask{ID: fmt.Sprintf("%032x", i), ScanTaskID: int64(i), TaskName: fmt.Sprintf("示例任务%d", i), Status: "queued", CreatedAt: time.Now().Add(time.Duration(i) * time.Second)}
		if err := repo.Create(ctx, task); err != nil {
			t.Fatal(err)
		}
	}
	task, err := repo.ClaimNext(ctx, "token", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.Finish(ctx, task.ID, "token", "completed", "output.docx", "/download", ""); err != nil {
		t.Fatal(err)
	}
	page, err := repo.List(ctx, dto.ListScanReportTasksQuery{Page: 1, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 || page.TotalPages != 2 || len(page.Items) != 2 || page.Items[0].ScanTaskID != 3 {
		t.Fatalf("pagination: %+v", page)
	}
	page, err = repo.List(ctx, dto.ListScanReportTasksQuery{Page: 1, PageSize: 20, ScanTaskID: 1, TaskName: "示例", Status: "completed"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || page.Items[0].FinishedAt == nil || page.Items[0].DownloadURL != "/download" {
		t.Fatalf("completion metadata: %+v", page)
	}
	page, err = repo.List(ctx, dto.ListScanReportTasksQuery{Page: 1, PageSize: 20, TaskName: "' OR 1=1 --"})
	if err != nil || page.Total != 0 {
		t.Fatalf("unsafe filter: %+v %v", page, err)
	}
}
