package service

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/scanreport"
	"ManScan/server/internal/repository"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type scanReportGeneratorFunc func(context.Context, int64, io.Writer) (string, error)

func (f scanReportGeneratorFunc) ExportReport(ctx context.Context, id int64, out io.Writer) (string, error) {
	return f(ctx, id, out)
}

func newReportTaskTestService(t *testing.T, generator ScanReportGenerator) *scanReportTaskService {
	t.Helper()
	dir := t.TempDir()
	db, err := gorm.Open(sqlite.Open(filepath.Join(dir, "reports.sqlite")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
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
	repo := repository.NewScanReportTaskRepository(db)
	if err := repo.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	scans := reportRepositoryStub{task: &entity.ScanTask{ID: 42, Name: "示例任务"}}
	if generator == nil {
		generator = scanReportGeneratorFunc(func(ctx context.Context, _ int64, out io.Writer) (string, error) {
			return "示例任务漏洞扫描报告.docx", scanreport.Write(ctx, out, dto.ScanReport{Title: "示例任务漏洞扫描报告", Company: "度小满科技（北京）有限公司"})
		})
	}
	svc, err := NewScanReportTaskService(repo, scans, generator, nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	return svc.(*scanReportTaskService)
}

func TestScanReportTaskCreateGenerateDownloadAndDelete(t *testing.T) {
	ctx := context.Background()
	s := newReportTaskTestService(t, nil)
	if err := os.RemoveAll(s.directory); err != nil {
		t.Fatal(err)
	}
	task, err := s.Create(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(s.directory, task.ID)); err != nil || !info.IsDir() {
		t.Fatalf("report task directory missing: info=%v err=%v", info, err)
	}
	if task.Status != "queued" || task.TaskName != "示例任务" || task.CreatedAt.IsZero() || task.FinishedAt != nil || task.DownloadURL != "" {
		t.Fatalf("queued metadata: %+v", task)
	}
	if _, err := s.Download(ctx, task.ID); !errors.Is(err, ErrScanReportNotReady) {
		t.Fatalf("download queued: %v", err)
	}
	s.processNextReport(ctx)
	task, err = s.Get(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "completed" || task.FinishedAt == nil || task.DownloadURL != scanReportDownloadURL(task.ID) {
		t.Fatalf("completed metadata: %+v", task)
	}
	// A completed report remains downloadable independently of its source scan.
	s.scans = reportRepositoryStub{}
	file, err := s.Download(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file.Content)
	closeErr := file.Content.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("read %v close %v", err, closeErr)
	}
	if int64(len(data)) != file.Size || file.FileName != "示例任务漏洞扫描报告.docx" {
		t.Fatal("download metadata mismatch")
	}
	if _, err := zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	page, err := s.List(ctx, dto.ListScanReportTasksQuery{ScanTaskID: 42, Status: "completed"})
	if err != nil || page.Total != 1 {
		t.Fatalf("list: %+v %v", page, err)
	}
	if err := s.Delete(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, task.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("record not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.directory, task.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("files not removed: %v", err)
	}
}

func TestScanReportTaskDeleteRunningPreventsRecreation(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	s := newReportTaskTestService(t, scanReportGeneratorFunc(func(_ context.Context, _ int64, out io.Writer) (string, error) {
		close(started)
		<-release
		_, err := io.WriteString(out, "late report")
		return "report.docx", err
	}))
	ctx := context.Background()
	task, err := s.Create(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); s.processNextReport(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not start")
	}
	deleteErr := s.Delete(ctx, task.ID)
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not finish")
	}
	if deleteErr != nil {
		t.Fatal(deleteErr)
	}
	if _, err := s.repo.FindByID(ctx, task.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("resurrected record: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.directory, task.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resurrected files: %v", err)
	}
}

func TestScanReportTaskFailureAndRetryDeletion(t *testing.T) {
	s := newReportTaskTestService(t, scanReportGeneratorFunc(func(_ context.Context, _ int64, out io.Writer) (string, error) {
		if _, err := io.WriteString(out, "partial"); err != nil {
			return "", err
		}
		return "", errors.New("private database details")
	}))
	ctx := context.Background()
	task, err := s.Create(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	s.processNextReport(ctx)
	task, err = s.Get(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if task.Status != "failed" || task.FinishedAt == nil || task.DownloadURL != "" || strings.Contains(task.ErrorMessage, "private") {
		t.Fatalf("failure metadata: %+v", task)
	}
	files, err := os.ReadDir(filepath.Join(s.directory, task.ID))
	if err != nil || len(files) != 0 {
		t.Fatalf("partial output survived: %v %v", files, err)
	}
	directory := s.directory
	s.directory = filepath.Join(directory, "missing-root")
	if err := s.Delete(ctx, task.ID); !errors.Is(err, ErrScanReportDeletePending) {
		t.Fatalf("deletion error lost: %v", err)
	}
	task, err = s.Get(ctx, task.ID)
	if err != nil || task.Status != "deleting" {
		t.Fatalf("cleanup state: %+v %v", task, err)
	}
	s.directory = directory
	s.cleanupReports(ctx)
	if _, err := s.Get(ctx, task.ID); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("retry failed: %v", err)
	}
}

func TestScanReportTaskRecoveryAndValidation(t *testing.T) {
	s := newReportTaskTestService(t, nil)
	ctx := context.Background()
	task, err := s.Create(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.repo.ClaimNext(ctx, strings.Repeat("a", 32), time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	s.processNextReport(ctx)
	task, err = s.Get(ctx, task.ID)
	if err != nil || task.Status != "completed" {
		t.Fatalf("recovery: %+v %v", task, err)
	}
	row, err := s.repo.FindByID(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.directory, task.ID, row.OutputFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Download(ctx, task.ID); !errors.Is(err, ErrScanReportFileMissing) {
		t.Fatalf("missing file: %v", err)
	}
	for _, id := range []string{"../outside", "", strings.Repeat("Z", 32)} {
		if _, err := s.Get(ctx, id); !errors.Is(err, ErrInvalidScanReportQuery) {
			t.Fatalf("invalid ID %q: %v", id, err)
		}
		if err := s.Delete(ctx, id); !errors.Is(err, ErrInvalidScanReportQuery) {
			t.Fatal(err)
		}
		if _, err := s.Download(ctx, id); !errors.Is(err, ErrInvalidScanReportQuery) {
			t.Fatal(err)
		}
	}
	for _, query := range []dto.ListScanReportTasksQuery{{Page: -1}, {PageSize: 101}, {Status: "invalid"}, {ScanTaskID: -1}} {
		if _, err := s.List(ctx, query); !errors.Is(err, ErrInvalidScanReportQuery) {
			t.Fatalf("invalid query %+v: %v", query, err)
		}
	}
}

func TestScanReportTaskShutdownLeavesRecoverableWork(t *testing.T) {
	started := make(chan struct{})
	s := newReportTaskTestService(t, scanReportGeneratorFunc(func(ctx context.Context, _ int64, output io.Writer) (string, error) {
		if _, err := io.WriteString(output, "partial"); err != nil {
			return "", err
		}
		close(started)
		<-ctx.Done()
		return "", ctx.Err()
	}))
	task, err := s.Create(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.processNextReport(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not stop")
	}
	row, err := s.repo.FindByID(context.Background(), task.ID)
	if err != nil || row.Status != "running" || row.LeaseUntil == nil || row.FinishedAt != nil || row.DownloadURL != "" {
		t.Fatalf("shutdown lost recoverable state: %+v %v", row, err)
	}
	files, err := os.ReadDir(filepath.Join(s.directory, task.ID))
	if err != nil || len(files) != 0 {
		t.Fatalf("partial file survived shutdown: %v %v", files, err)
	}
}

func TestScanReportTaskStorageRejectsEscapingSymlink(t *testing.T) {
	s := newReportTaskTestService(t, nil)
	ctx := context.Background()
	task, err := s.Create(ctx, 42)
	if err != nil {
		t.Fatal(err)
	}
	s.processNextReport(ctx)
	row, err := s.repo.FindByID(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(s.directory, task.ID, row.OutputFileName)
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "external.txt")
	if err := os.WriteFile(external, []byte("must remain private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, output); err != nil {
		t.Fatal(err)
	}
	file, err := s.Download(ctx, task.ID)
	if err == nil {
		s.closeFile(file.Content)
		t.Fatal("download followed a symlink outside report storage")
	}
	if err := s.Delete(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(external)
	if err != nil || string(data) != "must remain private" {
		t.Fatalf("deletion escaped report storage: %s %v", data, err)
	}
}
