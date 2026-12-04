package job_handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/secretbox"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type eipRoundTripper func(*http.Request) (*http.Response, error)

func (f eipRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func eipTestJob() entity.ScheduledJob {
	id := int64(7)
	return entity.ScheduledJob{APIKeyID: &id, ConfigJSON: "{}"}
}

func newEIPTestHandler(t *testing.T, roundTrip eipRoundTripper) (*eipSyncHandler, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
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
	if err := db.AutoMigrate(&entity.AssetConfigCenter{}); err != nil {
		t.Fatal(err)
	}
	// 与生产表的复合唯一约束一致，验证冲突时不会覆盖其他分类。
	if err := db.Exec("CREATE UNIQUE INDEX uk_item_name_big_category ON manscan_asset_config_centers(item_name, big_category)").Error; err != nil {
		t.Fatal(err)
	}
	h := NewEIPSyncHandler("http://example.test/", repository.NewAssetConfigCenterSyncRepository(db), eipAPIKeys{}, &eipLimiter{}).(*eipSyncHandler)
	h.clientFn = func(_, _ string) (*eipClient, error) {
		client, err := newEIPClient("http://example.test"+eipAPIPath, "test-token")
		if err == nil {
			client.httpClient.Transport = roundTrip
		}
		return client, err
	}
	return h, db
}

func eipResponse(body string, status int) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func eipPageJSON(t *testing.T, page, size, total int, ips ...string) string {
	t.Helper()
	items := make([]map[string]string, 0, len(ips))
	for i, ip := range ips {
		items = append(items, map[string]string{"id": fmt.Sprintf("%d-%d", page, i), "eip": ip})
	}
	body, err := json.Marshal(map[string]interface{}{"success": true, "data": items, "page": map[string]int{"pageNo": page, "pageSize": size, "totalCount": total}})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func eipRows(t *testing.T, db *gorm.DB) []entity.AssetConfigCenter {
	t.Helper()
	var rows []entity.AssetConfigCenter
	if err := db.Order("id ASC").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	return rows
}

func seedEIPRows(t *testing.T, db *gorm.DB, rows ...entity.AssetConfigCenter) {
	t.Helper()
	if err := db.Create(&rows).Error; err != nil {
		t.Fatal(err)
	}
}

func TestEIPSyncAllPagesAndScopedReplacement(t *testing.T) {
	const total = 1001
	requests := 0
	h, db := newEIPTestHandler(t, func(req *http.Request) (*http.Response, error) {
		requests++
		var body eipListRequest
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			return nil, err
		}
		wantPage := (requests-1)%3 + 1
		if req.Method != http.MethodPost || req.URL.Path != eipAPIPath || req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Authorization") != "Bearer test-token" ||
			body.PageNo != wantPage || body.PageSize != 500 || body.Order != "desc" || body.OrderBy != "createTime" || !reflect.DeepEqual(body.Region, []string{"hb-fsg"}) {
			t.Errorf("unexpected EIP request: page=%d body=%+v", wantPage, body)
		}
		ips := make([]string, 0, 500)
		for i := (body.PageNo - 1) * 500; i < min(body.PageNo*500, total); i++ {
			ips = append(ips, fmt.Sprintf("2001:db8::%x", i%1000+1))
		}
		return eipResponse(eipPageJSON(t, body.PageNo, 500, total, ips...), 200), nil
	})
	description := "keep existing description"
	seedEIPRows(t, db,
		entity.AssetConfigCenter{ID: 1, ItemName: "2001:db8::1", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: "disabled", Description: &description},
		entity.AssetConfigCenter{ID: 2, ItemName: "192.0.2.99", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: eipStatus},
		entity.AssetConfigCenter{ID: 3, ItemName: "198.51.100.99", BigCategory: "old-category", SmallCategory: eipSmallCategory, Status: eipStatus},
		entity.AssetConfigCenter{ID: 4, ItemName: "203.0.113.99", BigCategory: eipBigCategory, SmallCategory: "其他禁扫", Status: eipStatus},
		entity.AssetConfigCenter{ID: 5, ItemName: "2001:db8::2", BigCategory: "old-category", SmallCategory: eipSmallCategory, Status: "disabled"},
	)
	if err := h.Execute(context.Background(), eipTestJob(), entity.ScheduledJobRun{}, nil); err != nil {
		t.Fatal(err)
	}
	rows := eipRows(t, db)
	if requests != 3 || len(rows) != 1001 {
		t.Fatalf("requests=%d rows=%d", requests, len(rows))
	}
	for _, row := range rows {
		if row.ID == 4 {
			if row.SmallCategory != "其他禁扫" {
				t.Fatal("changed another category")
			}
			continue
		}
		if row.ID == 2 || row.ID == 3 || row.SmallCategory != eipSmallCategory || row.BigCategory != eipBigCategory || row.Status != eipStatus {
			t.Fatalf("incorrect synced row: %+v", row)
		}
		if row.ID == 1 {
			if row.Description == nil || *row.Description != description {
				t.Fatal("description was overwritten")
			}
		} else if row.Description != nil {
			t.Fatal("new record should have no description")
		}
	}
	if err := h.Execute(context.Background(), eipTestJob(), entity.ScheduledJobRun{}, nil); err != nil {
		t.Fatal(err)
	}
	if requests != 6 || !reflect.DeepEqual(rows, eipRows(t, db)) {
		t.Fatal("repeat sync was not idempotent")
	}
}

func TestEIPSyncFailurePreservesSnapshot(t *testing.T) {
	validLast := eipPageJSON(t, 2, 2, 3, "192.0.2.3")
	cases := []struct {
		name, body string
		status     int
	}{
		{"http_error", "unavailable", 503},
		{"business_error", "{\"success\":false,\"message\":\"test-token\"}", 200},
		{"invalid_json", "{", 200},
		{"early_empty_page", eipPageJSON(t, 2, 2, 3), 200},
		{"changed_total", eipPageJSON(t, 2, 2, 4, "192.0.2.3", "192.0.2.4"), 200},
		{"changed_size", eipPageJSON(t, 2, 1, 3, "192.0.2.3"), 200},
		{"wrong_page", eipPageJSON(t, 1, 2, 3, "192.0.2.3"), 200},
		{"invalid_ip", eipPageJSON(t, 2, 2, 3, "example.test"), 200},
		{"empty_ip", eipPageJSON(t, 2, 2, 3, ""), 200},
		{"unspecified_ip", eipPageJSON(t, 2, 2, 3, "0.0.0.0"), 200},
		{"missing_total", strings.Replace(validLast, "\"totalCount\":3", "\"unknown\":3", 1), 200},
		{"null_data", "{\"success\":true,\"data\":null,\"page\":{\"pageNo\":2,\"pageSize\":2,\"totalCount\":3}}", 200},
		{"repeated_id", strings.Replace(validLast, "\"id\":\"2-0\"", "\"id\":\"1-0\"", 1), 200},
		{"oversized_body", strings.Repeat(" ", eipMaxBody+1), 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			h, db := newEIPTestHandler(t, func(*http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return eipResponse(eipPageJSON(t, 1, 2, 3, "192.0.2.1", "192.0.2.2"), 200), nil
				}
				return eipResponse(tc.body, tc.status), nil
			})
			seedEIPRows(t, db, entity.AssetConfigCenter{ItemName: "192.0.2.99", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: eipStatus})
			before := eipRows(t, db)
			err := h.Execute(context.Background(), eipTestJob(), entity.ScheduledJobRun{}, nil)
			if err == nil || calls != 2 {
				t.Fatalf("error=%v calls=%d", err, calls)
			}
			if strings.Contains(err.Error(), "test-token") {
				t.Fatal("upstream body leaked into error")
			}
			if !reflect.DeepEqual(before, eipRows(t, db)) {
				t.Fatal("partial fetch changed database")
			}
		})
	}
}

func TestEIPSyncEmptySnapshotDeletesOnlyTargetCategory(t *testing.T) {
	h, db := newEIPTestHandler(t, func(*http.Request) (*http.Response, error) { return eipResponse(eipPageJSON(t, 1, 500, 0), 200), nil })
	seedEIPRows(t, db,
		entity.AssetConfigCenter{ID: 1, ItemName: "192.0.2.1", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: eipStatus},
		entity.AssetConfigCenter{ID: 2, ItemName: "192.0.2.2", BigCategory: "other", SmallCategory: eipSmallCategory, Status: eipStatus},
		entity.AssetConfigCenter{ID: 3, ItemName: "192.0.2.3", BigCategory: eipBigCategory, SmallCategory: "其他分类", Status: eipStatus},
	)
	if err := h.Execute(context.Background(), eipTestJob(), entity.ScheduledJobRun{}, nil); err != nil {
		t.Fatal(err)
	}
	rows := eipRows(t, db)
	if len(rows) != 1 || rows[0].ID != 3 {
		t.Fatalf("wrong deletion scope: %+v", rows)
	}
}

func TestEIPSyncDatabaseFailureRollsBackAllChanges(t *testing.T) {
	for _, failure := range []string{"delete_failure", "cross_category_conflict"} {
		t.Run(failure, func(t *testing.T) {
			h, db := newEIPTestHandler(t, func(*http.Request) (*http.Response, error) {
				return eipResponse(eipPageJSON(t, 1, 500, 3, "192.0.2.1", "192.0.2.2", "192.0.2.3"), 200), nil
			})
			seedEIPRows(t, db,
				entity.AssetConfigCenter{ItemName: "192.0.2.1", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: "disabled"},
				entity.AssetConfigCenter{ItemName: "192.0.2.99", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: eipStatus},
			)
			if failure == "delete_failure" {
				if err := db.Exec("CREATE TRIGGER fail_delete BEFORE DELETE ON manscan_asset_config_centers BEGIN SELECT RAISE(ABORT, 'test rollback'); END").Error; err != nil {
					t.Fatal(err)
				}
			} else {
				seedEIPRows(t, db, entity.AssetConfigCenter{ItemName: "192.0.2.3", BigCategory: eipBigCategory, SmallCategory: "其他分类", Status: eipStatus})
			}
			before := eipRows(t, db)
			if err := h.Execute(context.Background(), eipTestJob(), entity.ScheduledJobRun{}, nil); err == nil {
				t.Fatal("expected transaction failure")
			}
			if !reflect.DeepEqual(before, eipRows(t, db)) {
				t.Fatal("transaction did not roll back")
			}
		})
	}
}

func TestEIPSyncCancellationAndRepeatedPages(t *testing.T) {
	for _, mode := range []string{"cancelled", "repeated_page"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			h, db := newEIPTestHandler(t, func(*http.Request) (*http.Response, error) {
				calls++
				return eipResponse(eipPageJSON(t, calls, 2, 4, "192.0.2.1", "192.0.2.2"), 200), nil
			})
			seedEIPRows(t, db, entity.AssetConfigCenter{ItemName: "192.0.2.99", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: eipStatus})
			before := eipRows(t, db)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "cancelled" {
				cancel()
			}
			if err := h.Execute(ctx, eipTestJob(), entity.ScheduledJobRun{}, nil); err == nil {
				t.Fatal("expected error")
			}
			if mode == "cancelled" && calls != 0 {
				t.Fatal("cancelled task sent request")
			}
			if !reflect.DeepEqual(before, eipRows(t, db)) {
				t.Fatal("failed sync changed rows")
			}
		})
	}
}

type eipAPIKeys struct {
	service.ThirdPartyAPIKeyService
}

func (eipAPIKeys) GetPlaintext(_ context.Context, id int64) (*dto.ThirdPartyAPIKeyPlaintextResponse, error) {
	if id != 7 {
		return nil, errors.New("unexpected task API key ID")
	}
	return &dto.ThirdPartyAPIKeyPlaintextResponse{Key: "test-managed-key"}, nil
}

type eipLimiter struct {
	keyID int64
	calls int
	fail  bool
}

func (l *eipLimiter) Wait(_ context.Context, id int64) error {
	l.calls++
	expectedID := l.keyID
	if expectedID == 0 {
		expectedID = 7
	}
	if id != expectedID || (l.fail && l.calls == 2) {
		return errors.New("test limiter failure")
	}
	return nil
}

func TestEIPSyncManagedKeyLimitsEveryPage(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint(fail), func(t *testing.T) {
			calls := 0
			h, db := newEIPTestHandler(t, func(*http.Request) (*http.Response, error) {
				calls++
				return eipResponse(eipPageJSON(t, calls, 1, 2, fmt.Sprintf("192.0.2.%d", calls)), 200), nil
			})
			factory := h.clientFn
			h.clientFn = func(endpoint, token string) (*eipClient, error) {
				if token != "test-managed-key" {
					t.Fatal("API key not injected")
				}
				return factory(endpoint, token)
			}
			limiter := &eipLimiter{fail: fail}
			h.apiKeys, h.rateLimiter = eipAPIKeys{}, limiter
			// 每页限流必须使用任务关联的 API Key ID。
			id := int64(7)
			err := h.Execute(context.Background(), entity.ScheduledJob{APIKeyID: &id}, entity.ScheduledJobRun{}, nil)
			if limiter.calls != 2 || (err != nil) != fail {
				t.Fatalf("limiter calls=%d error=%v", limiter.calls, err)
			}
			if fail && (calls != 1 || len(eipRows(t, db)) != 0) {
				t.Fatal("limiter failure did not stop sync")
			}
			if !fail && (calls != 2 || len(eipRows(t, db)) != 2) {
				t.Fatal("managed key sync incomplete")
			}
		})
	}
}

func TestEIPSyncReadsTaskAPIKeyAndRotation(t *testing.T) {
	for _, keyID := range []int64{7, 19} {
		t.Run(fmt.Sprint(keyID), func(t *testing.T) {
			wantToken, requests := "test-original-key", 0
			h, db := newEIPTestHandler(t, nil)
			if err := db.AutoMigrate(&entity.ThirdPartyAPIKey{}); err != nil {
				t.Fatal(err)
			}
			box, err := secretbox.New(strings.Repeat("x", 32))
			if err != nil {
				t.Fatal(err)
			}
			ciphertext, err := box.Encrypt(wantToken)
			if err != nil {
				t.Fatal(err)
			}
			platformURL := "http://other.example.test/"
			if err := db.Create(&entity.ThirdPartyAPIKey{ID: keyID, PlatformURL: platformURL, EncryptedKey: ciphertext}).Error; err != nil {
				t.Fatal(err)
			}
			// 同平台有多条其他密钥也不能影响任务明确关联的记录。
			otherCiphertext, err := box.Encrypt("test-unselected-key")
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []int64{98, 99} {
				if err := db.Create(&entity.ThirdPartyAPIKey{ID: id, PlatformURL: "http://example.test/", EncryptedKey: otherCiphertext}).Error; err != nil {
					t.Fatal(err)
				}
			}
			h.apiKeys = service.NewThirdPartyAPIKeyService(repository.NewThirdPartyAPIKeyRepository(db), box)
			limiter := &eipLimiter{keyID: keyID}
			h.rateLimiter = limiter
			h.clientFn = func(endpoint, token string) (*eipClient, error) {
				client, err := newEIPClient(endpoint, token)
				if err != nil {
					return nil, err
				}
				client.httpClient.Transport = eipRoundTripper(func(req *http.Request) (*http.Response, error) {
					requests++
					if req.URL.String() != "http://example.test"+eipAPIPath || req.Header.Get("Authorization") != "Bearer "+wantToken {
						t.Fatal("task-associated credential was not used")
					}
					return eipResponse(eipPageJSON(t, 1, 500, 1, "192.0.2.1"), 200), nil
				})
				return client, nil
			}
			for run := 0; run < 2; run++ {
				if run == 1 {
					wantToken = "test-rotated-key"
					if _, err := h.apiKeys.Update(context.Background(), keyID, dto.UpdateThirdPartyAPIKeyRequest{PlatformURL: platformURL, Key: &wantToken}); err != nil {
						t.Fatal(err)
					}
				}
				if err := h.Execute(context.Background(), entity.ScheduledJob{APIKeyID: &keyID}, entity.ScheduledJobRun{}, nil); err != nil {
					t.Fatal(err)
				}
			}
			if requests != 2 || limiter.calls != 2 || len(eipRows(t, db)) != 1 {
				t.Fatal("task API key execution incomplete")
			}
		})
	}
}

func TestEIPSyncCredentialFailuresPreserveSnapshot(t *testing.T) {
	for _, mode := range []string{"missing_id", "zero_id", "negative_id", "missing_record", "empty", "bad_ciphertext", "invalid_platform"} {
		t.Run(mode, func(t *testing.T) {
			requests := 0
			h, db := newEIPTestHandler(t, func(*http.Request) (*http.Response, error) {
				requests++
				return eipResponse(eipPageJSON(t, 1, 500, 0), 200), nil
			})
			if err := db.AutoMigrate(&entity.ThirdPartyAPIKey{}); err != nil {
				t.Fatal(err)
			}
			box, err := secretbox.New(strings.Repeat("x", 32))
			if err != nil {
				t.Fatal(err)
			}
			ciphertext, err := box.Encrypt("test-database-key")
			if err != nil {
				t.Fatal(err)
			}
			h.apiKeys = service.NewThirdPartyAPIKeyService(repository.NewThirdPartyAPIKeyRepository(db), box)
			// 即使同平台有可用记录，未关联或无效的 ID 也不能回退到平台匹配。
			if err := db.Create(&entity.ThirdPartyAPIKey{ID: 99, PlatformURL: "http://example.test/", EncryptedKey: ciphertext}).Error; err != nil {
				t.Fatal(err)
			}
			job := eipTestJob()
			switch mode {
			case "missing_id":
				job.APIKeyID = nil
			case "zero_id":
				*job.APIKeyID = 0
			case "negative_id":
				*job.APIKeyID = -1
			case "invalid_platform":
				h.platformURL = "http://example.test/subpath"
			}
			if mode != "missing_record" {
				item := entity.ThirdPartyAPIKey{ID: 7, PlatformURL: "http://example.test/", EncryptedKey: ciphertext}
				if mode == "empty" {
					item.EncryptedKey = ""
				}
				if mode == "bad_ciphertext" {
					item.EncryptedKey = "not-encrypted-test-data"
				}
				if err := db.Create(&item).Error; err != nil {
					t.Fatal(err)
				}
			}
			seedEIPRows(t, db, entity.AssetConfigCenter{ItemName: "192.0.2.99", BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: eipStatus})
			before := eipRows(t, db)
			if err := h.Execute(context.Background(), job, entity.ScheduledJobRun{}, nil); err == nil {
				t.Fatal("accepted invalid task credential")
			}
			if requests != 0 || !reflect.DeepEqual(before, eipRows(t, db)) {
				t.Fatal("credential failure did not preserve snapshot")
			}
		})
	}
}
