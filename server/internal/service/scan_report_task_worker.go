package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ManScan/server/internal/model/entity"
	"gorm.io/gorm"
)

const reportOperationTimeout = 15 * time.Second

// Run processes one export at a time per service instance and resumes expired jobs.
func (s *scanReportTaskService) Run(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.cleanupReports(ctx)
		s.processNextReport(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *scanReportTaskService) cleanupReports(ctx context.Context) {
	tasks, err := s.repo.ListDeleting(ctx)
	if err != nil {
		s.logError("list deleted reports failed", "", err)
		return
	}
	for _, task := range tasks {
		if ctx.Err() != nil {
			return
		}
		if err := s.removeDeleted(ctx, task.ID); err != nil {
			s.logError("retry report deletion failed", task.ID, err)
		}
	}
}

func (s *scanReportTaskService) processNextReport(ctx context.Context) {
	token, err := newScanReportID()
	if err != nil {
		s.logError("generate report lease failed", "", err)
		return
	}
	task, err := s.repo.ClaimNext(ctx, token, time.Now())
	if errors.Is(err, gorm.ErrRecordNotFound) || ctx.Err() != nil {
		return
	}
	if err != nil {
		s.logError("claim report failed", "", err)
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				renewCtx, stop := context.WithTimeout(runCtx, reportOperationTimeout)
				err := s.repo.Renew(renewCtx, task.ID, token, time.Now())
				stop()
				if err != nil {
					s.logError("renew report lease failed", task.ID, err)
					cancel()
					return
				}
			}
		}
	}()
	output, runErr := s.generateReport(runCtx, task, token)
	interrupted := runCtx.Err() != nil
	cancel()
	<-done
	// A shutdown or lost lease leaves a running record recoverable after expiry.
	if interrupted || ctx.Err() != nil {
		if output != "" {
			s.removeReportOutput(task.ID, output)
		}
		return
	}
	status, url, message := "completed", scanReportDownloadURL(task.ID), ""
	if runErr != nil {
		status, url, message = "failed", "", "报告生成失败，请重新创建导出任务"
		if errors.Is(runErr, gorm.ErrRecordNotFound) {
			message = "原扫描任务已不存在，请选择其他任务导出"
		}
		s.logError("generate scan report failed", task.ID, runErr)
	}
	finishCtx, stop := context.WithTimeout(ctx, reportOperationTimeout)
	err = s.repo.Finish(finishCtx, task.ID, token, status, output, url, message)
	stop()
	if err != nil {
		s.logError("finish scan report failed", task.ID, err)
		// Keep output on ambiguous commit errors; a successful commit might
		// already reference it. A fenced-out attempt can safely delete its file.
		if errors.Is(err, gorm.ErrRecordNotFound) && output != "" {
			s.removeReportOutput(task.ID, output)
		}
		return
	}
	if s.logger != nil {
		s.logger.Info("scan report finished", "report_id", task.ID, "status", status)
	}
}

func (s *scanReportTaskService) generateReport(ctx context.Context, task *entity.ScanReportTask, token string) (output string, err error) {
	if !validScanReportID(task.ID) || !validScanReportID(token) {
		return "", ErrInvalidScanReportQuery
	}
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		return "", err
	}
	defer s.closeFile(root)
	partial := filepath.Join(task.ID, token+".part")
	final := filepath.Join(task.ID, token+".docx")
	// Do not recreate the task directory: deletion removes it permanently,
	// preventing an old worker from publishing files after DELETE succeeds.
	file, err := root.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	defer func() {
		if removeErr := root.Remove(partial); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			s.logError("remove partial report failed", task.ID, removeErr)
		}
	}()
	_, writeErr := s.generator.ExportReport(ctx, task.ScanTaskID, file)
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := root.Rename(partial, final); err != nil {
		return "", err
	}
	return token + ".docx", nil
}

func (s *scanReportTaskService) removeReportOutput(id, name string) {
	if !validScanReportID(id) || !validScanReportID(strings.TrimSuffix(name, ".docx")) || filepath.Ext(name) != ".docx" {
		return
	}
	root, err := os.OpenRoot(s.directory)
	if err != nil {
		s.logError("open report cleanup directory failed", id, err)
		return
	}
	defer s.closeFile(root)
	if err := root.Remove(filepath.Join(id, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.logError("remove stale report failed", id, err)
	}
}
