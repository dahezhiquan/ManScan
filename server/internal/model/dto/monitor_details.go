package dto

import (
	"ManScan/server/internal/pkg/monitoring"
	"time"
)

// MonitorCPU reports interval CPU utilization, where one host totals 100 percent.
type MonitorCPU struct {
	LogicalCores int              `json:"logical_cores"`
	UsedPercent  *float64         `json:"used_percent"`
	Cores        []MonitorCPUCore `json:"cores"`
}
type MonitorCPUCore struct {
	Name        string   `json:"name"`
	UsedPercent *float64 `json:"used_percent"`
}

// MonitorNetwork contains cumulative counters and interval rates per interface.
type MonitorNetwork struct {
	Name                  string   `json:"name"`
	BytesSent             uint64   `json:"bytes_sent"`
	BytesReceived         uint64   `json:"bytes_received"`
	SendBytesPerSecond    *float64 `json:"send_bytes_per_second"`
	ReceiveBytesPerSecond *float64 `json:"receive_bytes_per_second"`
	ErrorsIn              uint64   `json:"errors_in"`
	ErrorsOut             uint64   `json:"errors_out"`
	DropsIn               uint64   `json:"drops_in"`
	DropsOut              uint64   `json:"drops_out"`
}

// MonitorDiskIO is per-device data; device layers must not be summed blindly.
type MonitorDiskIO struct {
	Name                string   `json:"name"`
	ReadBytes           uint64   `json:"read_bytes"`
	WriteBytes          uint64   `json:"write_bytes"`
	ReadBytesPerSecond  *float64 `json:"read_bytes_per_second"`
	WriteBytesPerSecond *float64 `json:"write_bytes_per_second"`
	ReadIOPS            *float64 `json:"read_iops"`
	WriteIOPS           *float64 `json:"write_iops"`
	ReadLatencyMS       *float64 `json:"read_latency_ms"`
	WriteLatencyMS      *float64 `json:"write_latency_ms"`
}

type MonitorDataUsage struct {
	Key    string `json:"key"`
	Source string `json:"source"`
	Bytes  uint64 `json:"bytes"`
	Files  uint64 `json:"files"`
	Status string `json:"status"`
}

type MonitorServiceState struct {
	PID           int       `json:"pid"`
	StartedAt     time.Time `json:"started_at"`
	UptimeSeconds float64   `json:"uptime_seconds"`
	Version       string    `json:"version"`
	Revision      string    `json:"revision"`
	Modified      bool      `json:"modified"`
	GoVersion     string    `json:"go_version"`
	OS            string    `json:"os"`
	Architecture  string    `json:"architecture"`
}

type MonitorScanProcess struct {
	PID            int32     `json:"pid"`
	TaskID         int64     `json:"task_id"`
	Phase          string    `json:"phase"`
	StartedAt      time.Time `json:"started_at"`
	RuntimeSeconds float64   `json:"runtime_seconds"`
	CPUPercent     *float64  `json:"cpu_percent"`
	RSSBytes       *uint64   `json:"rss_bytes"`
	Status         string    `json:"status"`
}

type MonitorScanProcesses struct {
	Count     int                  `json:"count"`
	Truncated bool                 `json:"truncated"`
	Items     []MonitorScanProcess `json:"items"`
}

// MonitorDependencies reports HTTP-level success only, not remote business acknowledgements.
type MonitorDependencies struct {
	Items []monitoring.Dependency `json:"items"`
}
