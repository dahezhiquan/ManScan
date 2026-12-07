package handler

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/scanruntime"
	"ManScan/server/internal/service"
	"github.com/gin-gonic/gin"
)

type portProgressService struct {
	service.ScanTaskService
	stage string
	event string
}

func (s portProgressService) Subscribe(context.Context, int64, int64) (*dto.ScanTaskSummary, scanruntime.TaskProgressSnapshot, []scanruntime.TaskLogEvent, int64, chan scanruntime.TaskLogEvent, func() dto.ScanTaskSummary, func() scanruntime.TaskProgressSnapshot, func(), error) {
	ch := make(chan scanruntime.TaskLogEvent, 1)
	ch <- scanruntime.TaskLogEvent{Seq: 1, Type: s.event}
	close(ch)
	p := scanruntime.TaskProgressSnapshot{Requests: 25, Percent: 50, ProgressStatus: "calculating", ProgressStage: s.stage}
	if s.stage == "port_scan" {
		p.PortScanTotalRequests = new(int64(50))
	}
	return &dto.ScanTaskSummary{ID: 1}, scanruntime.TaskProgressSnapshot{}, nil, 0, ch, nil, func() scanruntime.TaskProgressSnapshot { return p }, nil, nil
}

func TestPortProgressSSEIncludesCountersAndClearsStagePercent(t *testing.T) {
	for _, event := range []string{"port_scan_progress", "port_scan_completed", "port_scan_cache_reused"} {
		t.Run(event, func(t *testing.T) {
			stage := "port_scan"
			if event != "port_scan_progress" {
				stage = "preflight"
			}
			writer := httptest.NewRecorder()
			ctx, _ := gin.CreateTestContext(writer)
			ctx.Request = httptest.NewRequest("GET", "/api/v1/scans/1/stream", nil)
			ctx.Params = gin.Params{{Key: "id", Value: "1"}}
			handler := NewScanTaskHandler(portProgressService{stage: stage, event: event})
			handler.Stream(ctx)
			var found bool
			for _, block := range strings.Split(writer.Body.String(), "\n\n") {
				if !strings.HasPrefix(block, "event: event\ndata: ") {
					continue
				}
				var payload struct {
					Progress map[string]interface{} `json:"progress"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(block, "event: event\ndata: ")), &payload); err != nil {
					t.Fatal(err)
				}
				p := payload.Progress
				if p["requests"] != float64(25) || p["total_requests"] != nil {
					t.Fatalf("progress=%v", p)
				}
				percent, exists := p["percent"]
				portTotal, totalExists := p["port_scan_total_requests"]
				if !totalExists || (stage == "port_scan" && portTotal != float64(50)) || (stage == "preflight" && portTotal != nil) {
					t.Fatalf("stage=%s port estimate=%v", stage, p)
				}
				if !exists || (stage == "port_scan" && percent != float64(50)) || (stage == "preflight" && percent != nil) {
					t.Fatalf("stage=%s progress=%v", stage, p)
				}
				found = true
			}
			if !found {
				t.Fatalf("no progress event: %s", writer.Body.String())
			}
		})
	}
}
