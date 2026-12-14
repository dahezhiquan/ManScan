package handler

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http/httptest"
	"strings"
	"testing"

	"ManScan/server/internal/service"
	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type reportServiceStub struct {
	service.ScanTaskService
	err    error
	called *bool
}

func (s reportServiceStub) ExportReport(_ context.Context, id int64, out io.Writer) (string, error) {
	*s.called = true
	if s.err != nil {
		return "", s.err
	}
	_, err := out.Write([]byte("complete docx"))
	return "任务/\r\n示例漏洞扫描报告.docx", err
}

func TestScanReportHandlerDownloadAndErrors(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		err      error
		status   int
		called   bool
	}{
		{"download", "1", nil, 200, true}, {"invalid", "0", nil, 400, false}, {"malformed", "abc", nil, 400, false},
		{"missing", "1", gorm.ErrRecordNotFound, 404, true}, {"failed", "1", errors.New("database detail"), 500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest("GET", "/api/v1/scans/"+tc.id+"/report", nil)
			c.Params = gin.Params{{Key: "id", Value: tc.id}}
			NewScanTaskHandler(reportServiceStub{err: tc.err, called: &called}).ExportReport(c)
			if w.Code != tc.status || called != tc.called {
				t.Fatalf("status %d called %v", w.Code, called)
			}
			if tc.status == 200 {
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
			} else if !strings.Contains(w.Body.String(), `"code":`) || strings.Contains(w.Body.String(), "database detail") {
				t.Fatalf("invalid error response %s", w.Body.String())
			}
		})
	}
}
