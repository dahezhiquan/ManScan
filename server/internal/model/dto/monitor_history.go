package dto

import "encoding/json"

// MonitorHistoryQuery bounds a history page; times use RFC3339.
type MonitorHistoryQuery struct {
	StartTime string `form:"start_time" binding:"omitempty,max=40"`
	EndTime   string `form:"end_time" binding:"omitempty,max=40"`
	Cursor    string `form:"cursor" binding:"omitempty,max=20"`
	Limit     int    `form:"limit" binding:"omitempty,min=1,max=100"`
}

// MonitorHistoryResponse preserves the exact JSON numbers recorded at sampling time.
type MonitorHistoryResponse struct {
	InstanceID string            `json:"instance_id"`
	Items      []json.RawMessage `json:"items"`
	NextCursor string            `json:"next_cursor"`
}
