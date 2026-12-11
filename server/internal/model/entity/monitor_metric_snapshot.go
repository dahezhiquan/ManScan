package entity

import "time"

// MonitorMetricSnapshot stores one complete sample without retaining history in memory.
type MonitorMetricSnapshot struct {
	ID          uint64    `gorm:"primaryKey;autoIncrement"`
	InstanceID  string    `gorm:"size:64;not null;index:idx_monitor_instance_time,priority:1"`
	CollectedAt time.Time `gorm:"precision:6;not null;index:idx_monitor_instance_time,priority:2;index:idx_monitor_expiry"`
	Payload     string    `gorm:"type:longtext;not null"`
}

// TableName fixes the history table name independently of naming conventions.
func (MonitorMetricSnapshot) TableName() string { return "manscan_monitor_metric_snapshots" }
