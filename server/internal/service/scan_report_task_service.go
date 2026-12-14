package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/logx"
	"ManScan/server/internal/repository"
	"gorm.io/gorm"
)

var (
	ErrInvalidScanReportQuery  = errors.New("报告 ID 或查询条件不合法")
	ErrScanReportNotReady      = errors.New("报告尚未生成或正在删除")
	ErrScanReportFileMissing   = errors.New("报告文件不存在，请重新导出")
	ErrScanReportDeletePending = errors.New("报告文件清理失败，后台将继续重试")
)

// ScanReportGenerator writes a Word document using the current scan findings.
type ScanReportGenerator interface {
	ExportReport(context.Context, int64, io.Writer) (string, error)
}

// ScanReportDownload holds an opened file so download never trusts a client-supplied path.
type ScanReportDownload struct {
	Content  io.ReadCloser
	Size     int64
	FileName string
}

// ScanReportTaskService manages persistent, asynchronous report exports.
type ScanReportTaskService interface {
	Create(context.Context, int64) (*dto.ScanReportTaskResponse, error)
	Get(context.Context, string) (*dto.ScanReportTaskResponse, error)
	List(context.Context, dto.ListScanReportTasksQuery) (*dto.PageResult[dto.ScanReportTaskResponse], error)
	Delete(context.Context, string) error
	Download(context.Context, string) (*ScanReportDownload, error)
	Run(context.Context)
}

type scanReportTaskService struct {
	repo      repository.ScanReportTaskRepository
	scans     repository.ScanTaskRepository
	generator ScanReportGenerator
	logger    *logx.Logger
	directory string
}

// NewScanReportTaskService initializes the private report directory.
func NewScanReportTaskService(repo repository.ScanReportTaskRepository, scans repository.ScanTaskRepository, generator ScanReportGenerator, logger *logx.Logger, rootDir string) (ScanReportTaskService, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, errors.New("report storage root is required")
	}
	directory := filepath.Join(rootDir, "data", "scan-reports")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	return &scanReportTaskService{repo: repo, scans: scans, generator: generator, logger: logger, directory: directory}, nil
}

// Create persists a queued request before returning; workers never create task directories.
func (s *scanReportTaskService) Create(ctx context.Context, scanID int64) (*dto.ScanReportTaskResponse, error) {
	if scanID <= 0 {
		return nil, ErrInvalidScanReportQuery
	}
	if err := os.MkdirAll(s.directory, 0700); err != nil {
		return nil, err
	}
	scan, err := s.scans.FindByID(ctx, scanID)
	if err != nil {
		return nil, err
	}
	id, err := newScanReportID()
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		return nil, err
	}
	defer s.closeFile(root)
	if err := root.Mkdir(id, 0700); err != nil {
		return nil, err
	}
	task := &entity.ScanReportTask{ID: id, ScanTaskID: scanID, TaskName: scan.Name, Status: "queued"}
	if err := s.repo.Create(ctx, task); err != nil {
		// A failed acknowledgement can follow a successful commit. Only remove
		// the directory when a fresh read proves that the row was not created.
		checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportOperationTimeout)
		defer cancel()
		if _, checkErr := s.repo.FindByID(checkCtx, id); errors.Is(checkErr, gorm.ErrRecordNotFound) {
			if removeErr := root.RemoveAll(id); removeErr != nil {
				s.logError("remove uncreated report directory failed", id, removeErr)
			}
		}
		return nil, err
	}
	if s.logger != nil {
		s.logger.Info("scan report queued", "report_id", id, "task_id", scanID)
	}
	return scanReportTaskResponse(task), nil
}

// Get returns the persisted public status of one report.
func (s *scanReportTaskService) Get(ctx context.Context, id string) (*dto.ScanReportTaskResponse, error) {
	if !validScanReportID(id) {
		return nil, ErrInvalidScanReportQuery
	}
	task, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return scanReportTaskResponse(task), nil
}

// List validates filters and excludes internal file and lease metadata.
func (s *scanReportTaskService) List(ctx context.Context, query dto.ListScanReportTasksQuery) (*dto.PageResult[dto.ScanReportTaskResponse], error) {
	if query.Page == 0 {
		query.Page = 1
	}
	if query.PageSize == 0 {
		query.PageSize = 20
	}
	query.TaskName = strings.TrimSpace(query.TaskName)
	query.Status = strings.ToLower(strings.TrimSpace(query.Status))
	if query.Page < 1 || query.Page > 1000000 || query.PageSize < 1 || query.PageSize > 100 || query.ScanTaskID < 0 || len(query.TaskName) > 1024 {
		return nil, ErrInvalidScanReportQuery
	}
	switch query.Status {
	case "", "queued", "running", "completed", "failed", "deleting":
	default:
		return nil, ErrInvalidScanReportQuery
	}
	page, err := s.repo.List(ctx, query)
	if err != nil {
		return nil, err
	}
	items := make([]dto.ScanReportTaskResponse, 0, len(page.Items))
	for i := range page.Items {
		items = append(items, *scanReportTaskResponse(&page.Items[i]))
	}
	return &dto.PageResult[dto.ScanReportTaskResponse]{Page: page.Page, PageSize: page.PageSize, Total: page.Total, TotalPages: page.TotalPages, Items: items}, nil
}

// Delete first fences workers, then removes files and finally the durable cleanup record.
func (s *scanReportTaskService) Delete(ctx context.Context, id string) error {
	if !validScanReportID(id) {
		return ErrInvalidScanReportQuery
	}
	if err := s.repo.BeginDelete(ctx, id); err != nil {
		return err
	}
	if err := s.removeDeleted(ctx, id); err != nil {
		s.logError("scan report deletion pending", id, err)
		return ErrScanReportDeletePending
	}
	return nil
}

// Download opens an already completed report inside its private storage root.
func (s *scanReportTaskService) Download(ctx context.Context, id string) (*ScanReportDownload, error) {
	if !validScanReportID(id) {
		return nil, ErrInvalidScanReportQuery
	}
	task, err := s.repo.FindByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if task.Status != "completed" {
		return nil, ErrScanReportNotReady
	}
	if !validScanReportID(strings.TrimSuffix(task.OutputFileName, ".docx")) || !strings.HasSuffix(task.OutputFileName, ".docx") {
		return nil, ErrScanReportFileMissing
	}
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		return nil, err
	}
	defer s.closeFile(root)
	file, err := root.Open(filepath.Join(id, task.OutputFileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrScanReportFileMissing
	}
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		s.closeFile(file)
		return nil, err
	}
	if !info.Mode().IsRegular() {
		s.closeFile(file)
		return nil, ErrScanReportFileMissing
	}
	return &ScanReportDownload{Content: file, Size: info.Size(), FileName: task.TaskName + "漏洞扫描报告.docx"}, nil
}

func (s *scanReportTaskService) removeDeleted(ctx context.Context, id string) error {
	if !validScanReportID(id) {
		return ErrInvalidScanReportQuery
	}
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		return err
	}
	defer s.closeFile(root)
	if err := root.RemoveAll(id); err != nil {
		return err
	}
	if err := s.repo.Delete(ctx, id); err != nil {
		return err
	}
	if s.logger != nil {
		s.logger.Info("scan report deleted", "report_id", id)
	}
	return nil
}

func (s *scanReportTaskService) closeFile(file io.Closer) {
	if err := file.Close(); err != nil {
		s.logError("close report file failed", "", err)
	}
}

func (s *scanReportTaskService) logError(message, id string, err error) {
	if s.logger != nil {
		s.logger.Error(message, "report_id", id, "error", err)
	}
}

func scanReportTaskResponse(task *entity.ScanReportTask) *dto.ScanReportTaskResponse {
	url := ""
	if task.Status == "completed" {
		url = task.DownloadURL
	}
	return &dto.ScanReportTaskResponse{ID: task.ID, ScanTaskID: task.ScanTaskID, TaskName: task.TaskName, Status: task.Status, CreatedAt: task.CreatedAt, FinishedAt: task.FinishedAt, DownloadURL: url, ErrorMessage: task.ErrorMessage}
}

func newScanReportID() (string, error) {
	var data [16]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(data[:]), nil
}

func validScanReportID(id string) bool {
	if len(id) != 32 || id != strings.ToLower(id) {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func scanReportDownloadURL(id string) string {
	return fmt.Sprintf("/api/v1/scan-reports/%s/download", id)
}
