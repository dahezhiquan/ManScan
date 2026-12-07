package handler

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/scanruntime"
	"ManScan/server/internal/service"
	"github.com/gin-gonic/gin"
)

type livePortLogService struct {
	service.ScanTaskService
	events chan scanruntime.TaskLogEvent
}

func (s livePortLogService) Subscribe(context.Context, int64, int64) (*dto.ScanTaskSummary, scanruntime.TaskProgressSnapshot, []scanruntime.TaskLogEvent, int64, chan scanruntime.TaskLogEvent, func() dto.ScanTaskSummary, func() scanruntime.TaskProgressSnapshot, func(), error) {
	return &dto.ScanTaskSummary{ID: 1}, scanruntime.TaskProgressSnapshot{}, nil, 0, s.events, nil, nil, nil, nil
}

func TestPortScanLiveSSEFlushesBeforeCompletion(t *testing.T) {
	events := make(chan scanruntime.TaskLogEvent)
	handler := NewScanTaskHandler(livePortLogService{events: events})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _ := gin.CreateTestContext(w)
		c.Request = r
		c.Params = gin.Params{{Key: "id", Value: "1"}}
		handler.Stream(c)
	}))
	defer server.Close()
	defer close(events)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/api/v1/scans/1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTP status=%d", response.StatusCode)
	}
	reader := bufio.NewReader(response.Body)
	readBlock := func() string {
		t.Helper()
		var block strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			block.WriteString(line)
			if line == "\n" {
				return block.String()
			}
		}
	}
	if block := readBlock(); !strings.HasPrefix(block, "event: snapshot\n") {
		t.Fatalf("unexpected snapshot: %s", block)
	}
	for i, eventType := range []string{"port_scan_result", "port_scan_verified", "port_scan_verification_failed"} {
		event := scanruntime.TaskLogEvent{Seq: int64(i + 1), Level: "info", Type: eventType, Message: "fixture"}
		select {
		case events <- event:
		case <-ctx.Done():
			t.Fatal("stream stopped consuming live port events")
		}
		block := readBlock()
		const prefix = "event: event\ndata: "
		if !strings.HasPrefix(block, prefix) {
			t.Fatalf("unexpected SSE event: %s", block)
		}
		var payload struct {
			Event scanruntime.TaskLogEvent `json:"event"`
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(block, prefix)), &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Event.Type != eventType || payload.Event.Seq != event.Seq {
			t.Fatalf("unexpected event: %+v", payload.Event)
		}
	}
	// The producer is still open and has sent no completion or progress event.
}
