package entity

import "time"

// ScanReportTask stores a durable export request independently of the scan's lifecycle.
type ScanReportTask struct {
	ID             string     `gorm:"column:id;type:char(32);primaryKey"`
	ScanTaskID     int64      `gorm:"column:scan_task_id;not null;index"`
	TaskName       string     `gorm:"column:task_name;type:text;not null"`
	Status         string     `gorm:"column:status;type:varchar(16);not null;index"`
	CreatedAt      time.Time  `gorm:"column:created_at;not null;autoCreateTime;index"`
	FinishedAt     *time.Time `gorm:"column:finished_at"`
	DownloadURL    string     `gorm:"column:download_url;type:varchar(256);not null;default:''"`
	OutputFileName string     `gorm:"column:output_file_name;type:varchar(64);not null;default:''"`
	ErrorMessage   string     `gorm:"column:error_message;type:varchar(256);not null;default:''"`
	LeaseToken     string     `gorm:"column:lease_token;type:char(32);not null;default:''"`
	LeaseUntil     *time.Time `gorm:"column:lease_until;index"`
}

// TableName returns the report export table.
func (ScanReportTask) TableName() string { return "manscan_scan_report_tasks" }
