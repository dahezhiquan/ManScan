package dto

import "time"

// MonitorMetric 表示一个资源的当前容量；采集失败时数值为 null。
type MonitorMetric struct {
	Key         string     `json:"key"`
	Name        string     `json:"name"`
	Unit        string     `json:"unit"`
	Status      string     `json:"status"`
	Message     string     `json:"message"`
	SampledAt   *time.Time `json:"sampled_at,omitempty"`
	Details     any        `json:"details,omitempty"`
	Total       *uint64    `json:"total"`
	Used        *uint64    `json:"used"`
	Available   *uint64    `json:"available"`
	UsedPercent *float64   `json:"used_percent"`
}

// MonitorMetricsResponse 是一次实时采集的指标列表。
type MonitorMetricsResponse struct {
	CollectedAt time.Time       `json:"collected_at"`
	Items       []MonitorMetric `json:"items"`
}
