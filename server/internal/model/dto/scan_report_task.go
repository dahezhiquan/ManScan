package dto

import "time"

// ListScanReportTasksQuery contains validated report-list filters.
type ListScanReportTasksQuery struct {
	Page, PageSize   int
	ScanTaskID       int64
	TaskName, Status string
}

// ScanReportTaskResponse exposes status and a protected download route, never a disk path.
type ScanReportTaskResponse struct {
	ID           string     `json:"id"`
	ScanTaskID   int64      `json:"scan_task_id"`
	TaskName     string     `json:"task_name"`
	Status       string     `json:"status"`
	CreatedAt    time.Time  `json:"created_at"`
	FinishedAt   *time.Time `json:"finished_at"`
	DownloadURL  string     `json:"download_url"`
	ErrorMessage string     `json:"error_message"`
}
