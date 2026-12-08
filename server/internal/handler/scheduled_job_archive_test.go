package handler

import (
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ManScan/server/internal/middleware"
	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/service"
	"github.com/gin-gonic/gin"
)

type archiveControlStub struct {
	service.ScheduledJobService
	called bool
	config string
	body   []byte
}

func (s *archiveControlStub) UploadArchive(_ context.Context, _ int64, r io.Reader) (*dto.ScheduledJobArchive, error) {
	s.called = true
	var err error
	s.body, err = io.ReadAll(r)
	return &dto.ScheduledJobArchive{FileName: "cvelist.zip"}, err
}
func (s *archiveControlStub) Trigger(context.Context, int64, string) (*dto.TriggerScheduledJobResponse, error) {
	s.called = true
	return &dto.TriggerScheduledJobResponse{}, nil
}
func (s *archiveControlStub) TriggerWithConfig(_ context.Context, _ int64, config string) (*dto.TriggerScheduledJobResponse, error) {
	s.called = true
	s.config = config
	return &dto.TriggerScheduledJobResponse{}, nil
}

func TestScheduledJobArchiveUploadHandler(t *testing.T) {
	for _, tc := range []struct {
		name, role, id, field, file string
		status                      int
	}{
		{"admin", "admin", "7", "file", "full.zip", 200},
		{"non-admin", "user", "7", "file", "full.zip", 403},
		{"invalid ID", "admin", "0", "file", "full.zip", 400},
		{"wrong extension", "admin", "7", "file", "data.txt", 400},
		{"wrong field", "admin", "7", "other", "full.zip", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &archiveControlStub{}
			router := gin.New()
			router.Use(func(c *gin.Context) { c.Set(middleware.ContextUserRoleKey, tc.role) })
			router.POST("/scheduled-jobs/:id/archives", NewScheduledJobHandler(stub).UploadArchive)
			var body bytes.Buffer
			writer := multipart.NewWriter(&body)
			part, err := writer.CreateFormFile(tc.field, tc.file)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(part, "zip content"); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/scheduled-jobs/"+tc.id+"/archives", &body)
			req.Header.Set("Content-Type", writer.FormDataContentType())
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status || stub.called != (tc.status == 200) {
				t.Fatalf("status=%d called=%v body=%s", rec.Code, stub.called, rec.Body.String())
			}
			if tc.status == 200 && string(stub.body) != "zip content" {
				t.Fatal("file stream changed")
			}
		})
	}
}

func TestScheduledJobTriggerExecutionConfigHandler(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"legacy empty", "", 202}, {"empty object", `{}`, 202},
		{"local override", `{"config_json":"{\"source\":\"local\"}"}`, 202},
		{"invalid JSON", `{`, 400}, {"unknown field", `{"source":"local"}`, 400},
		{"wrong type", `{"config_json":{}}`, 400}, {"trailing object", `{} {}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &archiveControlStub{}
			router := gin.New()
			router.Use(func(c *gin.Context) { c.Set(middleware.ContextUserRoleKey, "admin") })
			router.POST("/scheduled-jobs/:id/trigger", NewScheduledJobHandler(stub).Trigger)
			req := httptest.NewRequest(http.MethodPost, "/scheduled-jobs/7/trigger", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != tc.status || stub.called != (tc.status == 202) {
				t.Fatalf("status=%d called=%v body=%s", rec.Code, stub.called, rec.Body.String())
			}
			if tc.name == "local override" && stub.config != `{"source":"local"}` {
				t.Fatal("execution override not forwarded")
			}
		})
	}
}
