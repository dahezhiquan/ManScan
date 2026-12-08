package job_handlers

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

type cvelistAPIKeysStub struct {
	service.ThirdPartyAPIKeyService
	platform string
	key      string
	getErr   error
	plainErr error
	reads    int
}

func (s *cvelistAPIKeysStub) Get(context.Context, int64) (*dto.ThirdPartyAPIKeyListItem, error) {
	return &dto.ThirdPartyAPIKeyListItem{PlatformURL: s.platform}, s.getErr
}

func (s *cvelistAPIKeysStub) GetPlaintext(context.Context, int64) (*dto.ThirdPartyAPIKeyPlaintextResponse, error) {
	s.reads++
	return &dto.ThirdPartyAPIKeyPlaintextResponse{Key: s.key}, s.plainErr
}

func TestCVEListConfiguredKeyExecution(t *testing.T) {
	for _, configured := range []bool{false, true} {
		t.Run(map[bool]string{false: "anonymous", true: "configured"}[configured], func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", "unused-example-environment-token")
			root := t.TempDir()
			keys := &cvelistAPIKeysStub{platform: "https://github.com", key: "example-test-token"}
			keyID, waits, requests := int64(12), 0, 0
			limiter := requestLimiterFunc(func(_ context.Context, id int64) error {
				if id != keyID {
					t.Error("wrong API Key used for shared quota")
				}
				waits++
				return nil
			})
			h := NewCVEListComponentsHandler(root, repository.NewCVEListComponentsRepository(newCvelistTestDB(t)), keys, limiter).(*cvelistComponentsHandler)
			data, asset := cvelistArchiveFixture(t)
			h.sourceFn = func(ctx context.Context, name string, previous *cvelistArchiveAsset, _ int, _ service.ProgressReporter, access cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
				client := &cvelistArchiveClient{access: access, httpClient: &http.Client{Transport: cvelistRoundTrip(func(req *http.Request) (*http.Response, error) {
					requests++
					want := ""
					if configured {
						want = "Bearer " + keys.key
					}
					if req.Header.Get("Authorization") != want {
						t.Error("unexpected GitHub authorization")
					}
					body := data
					if strings.HasSuffix(req.URL.Path, "/latest") {
						body = cvelistReleaseBody(t, asset)
					}
					return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}, nil
				})}}
				return client.prepare(ctx, name, previous)
			}
			job := entity.ScheduledJob{ID: 1, ConfigJSON: `{}`}
			if configured {
				job.APIKeyID = &keyID
			}
			if err := h.Execute(context.Background(), job, entity.ScheduledJobRun{ID: 1}, nil); err != nil {
				t.Fatal(err)
			}
			if requests != 2 || (configured && (waits != 2 || keys.reads != 1)) || (!configured && (waits != 0 || keys.reads != 0)) {
				t.Fatalf("requests=%d quota waits=%d key reads=%d", requests, waits, keys.reads)
			}
			for _, name := range []string{"job-1.checkpoint.json", "run-1.json"} {
				body, err := os.ReadFile(filepath.Join(root, "data/tmp/cvelist_components", name))
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(body, []byte(keys.key)) {
					t.Fatal("credential persisted to task output")
				}
			}
		})
	}
}

func TestCVEListInvalidKeyStopsBeforeDownload(t *testing.T) {
	for _, tc := range []struct {
		name, platform, key string
		getErr, plainErr    error
		missingService      bool
		missingLimiter      bool
	}{
		{name: "wrong platform", platform: "https://example.test", key: "example-test-token"},
		{name: "lookalike platform", platform: "https://github.com.example.test", key: "example-test-token"},
		{name: "HTTP platform", platform: "http://github.com", key: "example-test-token"},
		{name: "wrong port", platform: "https://github.com:8443", key: "example-test-token"},
		{name: "missing key", getErr: errors.New("key not found")},
		{name: "decryption failure", platform: "https://api.github.com", plainErr: errors.New("decryption failed")},
		{name: "empty key", platform: "https://github.com", key: " "},
		{name: "invalid key", platform: "https://github.com", key: "example\r\ninvalid"},
		{name: "missing service", missingService: true},
		{name: "missing limiter", missingLimiter: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := &cvelistAPIKeysStub{platform: tc.platform, key: tc.key, getErr: tc.getErr, plainErr: tc.plainErr}
			h := NewCVEListComponentsHandler(t.TempDir(), repository.NewCVEListComponentsRepository(newCvelistTestDB(t)), keys, requestLimiterFunc(func(context.Context, int64) error { return nil })).(*cvelistComponentsHandler)
			if tc.missingService {
				h.apiKeys = nil
			}
			if tc.missingLimiter {
				h.rateLimiter = nil
			}
			h.sourceFn = func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
				t.Error("invalid key reached archive download")
				return nil, nil, errors.New("unexpected download")
			}
			id := int64(12)
			if err := h.Execute(context.Background(), entity.ScheduledJob{ID: 1, APIKeyID: &id, ConfigJSON: `{}`}, entity.ScheduledJobRun{ID: 1}, nil); err == nil {
				t.Fatal("invalid key accepted")
			}
		})
	}
}

func TestCVEListKeyNotForwardedToDownloads(t *testing.T) {
	for _, useAPI := range []bool{true, false} {
		t.Run(map[bool]string{true: "asset API", false: "browser fallback"}[useAPI], func(t *testing.T) {
			data, asset := cvelistArchiveFixture(t)
			requests, waits := 0, 0
			client := &cvelistArchiveClient{access: cvelistGitHubAccess{token: "example-test-token", beforeRequest: func(context.Context) error { waits++; return nil }}}
			client.httpClient = &http.Client{Transport: cvelistRoundTrip(func(req *http.Request) (*http.Response, error) {
				requests++
				want := ""
				if useAPI && requests == 1 {
					want = "Bearer example-test-token"
				}
				if req.Header.Get("Authorization") != want {
					t.Error("credential forwarded to download redirect or browser link")
				}
				if requests <= 2 {
					location := "https://release-assets.githubusercontent.com/example.zip"
					if requests == 2 {
						// A later redirect back to the API must not restore credentials.
						location = "https://api.github.com/example.zip"
					}
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{location}}, Body: io.NopCloser(strings.NewReader(""))}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, ContentLength: int64(len(data)), Body: io.NopCloser(bytes.NewReader(data))}, nil
			})}
			if err := client.download(context.Background(), filepath.Join(t.TempDir(), "full.zip"), asset, useAPI); err != nil {
				t.Fatal(err)
			}
			if requests != 3 || (useAPI && waits != 1) || (!useAPI && waits != 0) {
				t.Fatalf("requests=%d quota waits=%d", requests, waits)
			}
		})
	}
}

func TestCVEListKeyQuotaCancellationAndRetry(t *testing.T) {
	waits, requests := 0, 0
	failure := errors.New("quota unavailable")
	client := &cvelistArchiveClient{access: cvelistGitHubAccess{token: "example-test-token", beforeRequest: func(ctx context.Context) error {
		waits++
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return failure
	}}, httpClient: &http.Client{Transport: cvelistRoundTrip(func(*http.Request) (*http.Response, error) {
		requests++
		return nil, errors.New("unexpected request")
	})}}
	err := client.retry(context.Background(), "test", func(ctx context.Context) error { _, err := client.latest(ctx); return err })
	if !errors.Is(err, failure) || waits != 3 || requests != 0 {
		t.Fatalf("retry: err=%v waits=%d requests=%d", err, waits, requests)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.latest(ctx); !errors.Is(err, context.Canceled) || requests != 0 {
		t.Fatalf("cancel: err=%v requests=%d", err, requests)
	}
}

func TestCVEListAuthenticatedMetadataDoesNotRedirect(t *testing.T) {
	requests := 0
	client := &cvelistArchiveClient{access: cvelistGitHubAccess{token: "example-test-token"}, httpClient: &http.Client{Transport: cvelistRoundTrip(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.Host != "api.github.com" || req.Header.Get("Authorization") != "Bearer example-test-token" {
			t.Error("unexpected metadata request")
		}
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": []string{"https://example.test/redirect"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}}
	if _, err := client.latest(context.Background()); err == nil || requests != 1 {
		t.Fatalf("redirect: err=%v requests=%d", err, requests)
	}
}
