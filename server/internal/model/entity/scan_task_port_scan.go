package entity

// ScanTaskPortScan stores the task's independent port-scan configuration.
type ScanTaskPortScan struct {
	TaskID     int64  `gorm:"column:task_id;primaryKey;autoIncrement:false"`
	Enabled    bool   `gorm:"column:enabled;not null"`
	ConfigJSON string `gorm:"column:config_json;type:json;not null"`
}

// TableName returns the independent task port-scan configuration table.
func (ScanTaskPortScan) TableName() string { return "manscan_scan_task_port_scan" }
