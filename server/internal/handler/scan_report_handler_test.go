package handler

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/service"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type reportTaskServiceStub struct {
	service.ScanReportTaskService
	err    error
	called bool
	query  dto.ListScanReportTasksQuery
}

func (s *reportTaskServiceStub) Create(context.Context, int64) (*dto.ScanReportTaskResponse, error) {
	s.called = true
	return &dto.ScanReportTaskResponse{ID: strings.Repeat("a", 32), TaskName: "示例任务", Status: "queued"}, s.err
}
func (s *reportTaskServiceStub) Get(context.Context, string) (*dto.ScanReportTaskResponse, error) {
	s.called = true
	return &dto.ScanReportTaskResponse{ID: strings.Repeat("a", 32), Status: "completed"}, s.err
}
func (s *reportTaskServiceStub) List(_ context.Context, query dto.ListScanReportTasksQuery) (*dto.PageResult[dto.ScanReportTaskResponse], error) {
	s.called = true
	s.query = query
	return &dto.PageResult[dto.ScanReportTaskResponse]{Items: []dto.ScanReportTaskResponse{}}, s.err
}
func (s *reportTaskServiceStub) Delete(context.Context, string) error { s.called = true; return s.err }
func (s *reportTaskServiceStub) Download(context.Context, string) (*service.ScanReportDownload, error) {
	s.called = true
	return &service.ScanReportDownload{Content: io.NopCloser(strings.NewReader("complete docx")), Size: 13, FileName: "任务/\r\n示例漏洞扫描报告.docx"}, s.err
}

func TestScanReportHandlerCreatesJob(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		err      error
		status   int
		called   bool
	}{
		{"queued", "42", nil, 202, true}, {"invalid", "0", nil, 400, false}, {"malformed", "abc", nil, 400, false},
		{"missing", "42", gorm.ErrRecordNotFound, 404, true}, {"failed", "42", errors.New("database detail"), 500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &reportTaskServiceStub{err: tc.err}
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("POST", "/api/v1/scans/"+tc.id+"/report", nil)
			c.Params = gin.Params{{Key: "id", Value: tc.id}}
			NewScanTaskHandler(nil, svc).ExportReport(c)
			if w.Code != tc.status || svc.called != tc.called {
				t.Fatalf("status %d called %v", w.Code, svc.called)
			}
			if !strings.Contains(w.Body.String(), `"code":`) || strings.Contains(w.Body.String(), "database detail") {
				t.Fatalf("invalid JSON response %s", w.Body.String())
			}
			if tc.status == 202 && (!strings.Contains(w.Body.String(), `"status":"queued"`) || w.Header().Get("Content-Disposition") != "") {
				t.Fatal("create should return a queued record, not a file")
			}
		})
	}
}

func TestScanReportHandlerListGetDeleteDownload(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, action := range []string{"list", "get", "delete", "download"} {
		t.Run(action, func(t *testing.T) {
			svc := &reportTaskServiceStub{}
			h := NewScanTaskHandler(nil, svc)
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Params = gin.Params{{Key: "report_id", Value: id}}
			c.Request = httptest.NewRequest("GET", "/api/v1/scan-reports?page=2&page_size=5&scan_task_id=42&task_name=example&status=completed", nil)
			switch action {
			case "list":
				h.ListReports(c)
			case "get":
				h.GetReport(c)
			case "delete":
				h.DeleteReport(c)
			case "download":
				h.DownloadReport(c)
			}
			if w.Code != http.StatusOK || !svc.called {
				t.Fatalf("status %d called %v", w.Code, svc.called)
			}
			if action == "list" && (svc.query.Page != 2 || svc.query.PageSize != 5 || svc.query.ScanTaskID != 42 || svc.query.TaskName != "example" || svc.query.Status != "completed") {
				t.Fatalf("filters: %+v", svc.query)
			}
			if action == "delete" && !strings.Contains(w.Body.String(), `"deleted":true`) {
				t.Fatal("missing deletion response")
			}
			if action == "download" {
				media, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
				if err != nil || media != "attachment" {
					t.Fatal("invalid attachment header")
				}
				if strings.ContainsAny(params["filename"], "\r\n/") || !strings.Contains(params["filename"], "漏洞扫描报告.docx") {
					t.Fatalf("unsafe filename %q", params["filename"])
				}
				if w.Header().Get("Cache-Control") != "no-store" || w.Body.String() != "complete docx" {
					t.Fatal("incomplete download")
				}
			}
		})
	}
}

func TestScanReportHandlerRejectsInvalidPagingAndErrors(t *testing.T) {
	for _, query := range []string{"page=0", "page=1000001", "page_size=101", "scan_task_id=-1", "scan_task_id=abc"} {
		svc := &reportTaskServiceStub{}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest("GET", "/api/v1/scan-reports?"+query, nil)
		NewScanTaskHandler(nil, svc).ListReports(c)
		if w.Code != 400 || svc.called {
			t.Fatalf("invalid query %q status %d", query, w.Code)
		}
	}
	for _, tc := range []struct {
		err    error
		status int
	}{{service.ErrInvalidScanReportQuery, 400}, {service.ErrScanReportNotReady, 503}, {service.ErrScanReportFileMissing, 404}, {service.ErrScanReportDeletePending, 500}} {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		reportTaskError(c, tc.err)
		if w.Code != tc.status {
			t.Fatalf("error %v status %d", tc.err, w.Code)
		}
	}
}
