package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/handler"
	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/errcode"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"

	"github.com/gin-gonic/gin"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestDocumentContentRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "documents.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.Exec(`CREATE TABLE manscan_doc_documents (
		id CHAR(26) PRIMARY KEY, title VARCHAR(200) NOT NULL,
		content_md LONGTEXT NOT NULL, updated_at DATETIME NOT NULL
	)`).Error; err != nil {
		t.Fatal(err)
	}

	title := "使用说明 100%_A+B's"
	maxTitle := strings.Repeat("文", 200)
	markdown := "# 最新版\n\n正文 <示例>\n"
	for _, document := range []struct{ id, title, content, updated string }{
		{"4", title, "较旧正文", "2026-01-01"},
		{"2", title, "同一时间的另一篇", "2026-01-02"},
		{"3", title, markdown, "2026-01-02"},
		{"5", maxTitle, "", "2026-01-03"},
	} {
		if err := db.Exec("INSERT INTO manscan_doc_documents (id, title, content_md, updated_at) VALUES (?, ?, ?, ?)",
			document.id, document.title, document.content, document.updated).Error; err != nil {
			t.Fatal(err)
		}
	}

	documentHandler := handler.NewDocDocumentHandler(service.NewDocDocumentService(repository.NewDocDocumentRepository(db)))
	router := NewRouter(nil, noopAuthHandler{}, documentTestAuthService{}, noopTemplateHandler{}, noopScanTaskHandler{},
		noopVulnerabilityHandler{}, noopAssetDomainHandler{}, noopAssetHostHandler{}, noopAssetConfigCenterHandler{},
		noopThirdPartyAPIKeyHandler{}, noopSettingHandler{}, noopDashboardHandler{}, noopVulnerabilityIntelligenceHandler{},
		nil, nil, documentHandler, nil, nil)
	const path = "/api/v1/documents/content"

	for _, test := range []struct {
		name, query, content string
		authenticated        bool
		status, code         int
	}{
		{"unauthenticated", "?title=" + url.QueryEscape(title), "", false, http.StatusUnauthorized, errcode.Unauthorized},
		{"latest matching title", "?title=" + url.QueryEscape(title), markdown, true, http.StatusOK, errcode.Success},
		{"200 Unicode characters and empty body", "?title=" + url.QueryEscape(maxTitle), "", true, http.StatusOK, errcode.Success},
		{"missing title", "", "", true, http.StatusBadRequest, errcode.InvalidParams},
		{"blank title", "?title=++", "", true, http.StatusBadRequest, errcode.InvalidParams},
		{"invalid UTF-8", "?title=%FF", "", true, http.StatusBadRequest, errcode.InvalidParams},
		{"title too long", "?title=" + url.QueryEscape(maxTitle+"文"), "", true, http.StatusBadRequest, errcode.InvalidParams},
		{"partial title", "?title=" + url.QueryEscape("使用说明"), "", true, http.StatusNotFound, errcode.NotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, path+test.query, nil)
			if test.authenticated {
				request.Header.Set("Authorization", "Bearer test-token")
			}
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			if recorder.Code != test.status {
				t.Fatalf("HTTP status = %d, want %d, body = %s", recorder.Code, test.status, recorder.Body.String())
			}
			var response struct {
				Code int                             `json:"code"`
				Data *dto.DocDocumentContentResponse `json:"data"`
			}
			if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if response.Code != test.code {
				t.Fatalf("response code = %d, want %d", response.Code, test.code)
			}
			if test.code == errcode.Success && (response.Data == nil || response.Data.ContentMD != test.content) {
				t.Fatalf("response data = %+v, want content_md %q", response.Data, test.content)
			}
		})
	}
}

type documentTestAuthService struct{ noopAuthService }

func (documentTestAuthService) Authenticate(_ context.Context, token string) (*service.AuthenticatedUser, error) {
	if token != "test-token" {
		return nil, service.ErrUnauthorized
	}
	return &service.AuthenticatedUser{User: &entity.User{ID: 1}}, nil
}
