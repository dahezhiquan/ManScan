package job_handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

type cvelistTestEntry struct {
	name string
	body []byte
}

func makeCvelistTestZIP(t *testing.T, entries ...cvelistTestEntry) []byte {
	t.Helper()
	var buffer bytes.Buffer
	w := zip.NewWriter(&buffer)
	for _, entry := range entries {
		f, err := w.CreateHeader(&zip.FileHeader{Name: entry.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(entry.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func writeCvelistTestZIP(t *testing.T, data []byte) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "full.zip")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func cvelistArchiveFixture(t *testing.T) ([]byte, *cvelistArchiveAsset) {
	t.Helper()
	data := makeCvelistTestZIP(t, cvelistTestEntry{"cves/2099/10xxx/" + testCvelistID + ".json", cvelistTestRecord(testCvelistID, `[{"product":"Example","versions":[{"version":"1","status":"affected"}]}]`)})
	h := sha256.Sum256(data)
	asset := testCvelistAsset()
	asset.Size = int64(len(data))
	asset.Digest = "sha256:" + hex.EncodeToString(h[:])
	asset.SHA256 = ""
	return data, asset
}

func TestCVEListZIPDirectAndNested(t *testing.T) {
	data, _ := cvelistArchiveFixture(t)
	for _, nested := range []bool{false, true} {
		t.Run(fmt.Sprint(nested), func(t *testing.T) {
			body := data
			if nested {
				body = makeCvelistTestZIP(t, cvelistTestEntry{"2099-01-01_all_CVEs_at_midnight.zip", data})
			}
			file := writeCvelistTestZIP(t, body)
			source, err := openCvelistZIP(context.Background(), file)
			if err != nil {
				t.Fatal(err)
			}
			item, err := source.fetch(context.Background(), testCvelistID)
			if err != nil || len(item.Components) != 1 || item.Components[0].Product != "Example" {
				t.Fatalf("snapshot=%+v err=%v", item, err)
			}
			if _, err := source.fetch(context.Background(), "CVE-2099-99999"); err == nil {
				t.Fatal("missing entry accepted")
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := source.fetch(ctx, testCvelistID); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			inner := source.nestedPath
			if err := source.close(); err != nil {
				t.Fatal(err)
			}
			if nested {
				if _, err := os.Stat(inner); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("inner ZIP not removed")
				}
			}
			entries, err := os.ReadDir(filepath.Dir(file))
			if err != nil || len(entries) != 1 {
				t.Fatalf("JSON files extracted: %v %v", entries, err)
			}
		})
	}
}

func TestCVEListZIPRejectsInvalidArchivesAndEntries(t *testing.T) {
	body := cvelistTestRecord(testCvelistID, `[]`)
	for _, data := range [][]byte{
		[]byte("not zip"),
		makeCvelistTestZIP(t, cvelistTestEntry{"notes.txt", []byte("no records")}),
		makeCvelistTestZIP(t, cvelistTestEntry{"../" + testCvelistID + ".json", body}),
		makeCvelistTestZIP(t, cvelistTestEntry{"a/" + testCvelistID + ".json", body}, cvelistTestEntry{"b/" + testCvelistID + ".json", body}),
		makeCvelistTestZIP(t, cvelistTestEntry{"a.zip", []byte("a")}, cvelistTestEntry{"b.zip", []byte("b")}),
	} {
		if source, err := openCvelistZIP(context.Background(), writeCvelistTestZIP(t, data)); err == nil {
			if err := source.close(); err != nil {
				t.Fatal(err)
			}
			t.Fatal("invalid archive accepted")
		}
	}
	for _, oversized := range []bool{false, true} {
		content := body
		if oversized {
			content = bytes.Repeat([]byte(" "), cvelistRecordMaxBytes+1)
		}
		data := makeCvelistTestZIP(t, cvelistTestEntry{testCvelistID + ".json", content})
		if !oversized {
			pos := bytes.Index(data, body)
			if pos < 0 {
				t.Fatal("fixture missing")
			}
			data[pos] = ' '
		}
		source, err := openCvelistZIP(context.Background(), writeCvelistTestZIP(t, data))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := source.fetch(context.Background(), testCvelistID); err == nil {
			t.Fatal("oversized/corrupt entry accepted")
		}
		if err := source.close(); err != nil {
			t.Fatal(err)
		}
	}
}

func cvelistReleaseBody(t *testing.T, asset *cvelistArchiveAsset) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{"tag_name": asset.Release, "assets": []any{
		map[string]any{"id": asset.ID, "name": asset.Name, "size": asset.Size, "digest": asset.Digest, "browser_download_url": asset.downloadURL()},
		map[string]any{"id": 99, "name": "2099-01-01_delta_CVEs_at_0100Z.zip", "size": 10},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestCVEListArchiveVerifiesReusesAndReplaces(t *testing.T) {
	data, asset := cvelistArchiveFixture(t)
	asset.Name += ".zip" // Name suffix alone must not imply nested compression.
	metadataCalls, downloads := 0, 0
	client := &cvelistArchiveClient{httpClient: &http.Client{Transport: cvelistRoundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "" {
			t.Fatal("unexpected credentials")
		}
		var body []byte
		switch req.URL.Path {
		case "/repos/CVEProject/cvelistV5/releases/latest":
			metadataCalls++
			body = cvelistReleaseBody(t, asset)
		case "/repos/CVEProject/cvelistV5/releases/assets/1", "/repos/CVEProject/cvelistV5/releases/assets/2":
			downloads++
			body = data
		default:
			t.Fatalf("unexpected request, including per-CVE HTTP: %s", req.URL)
			return nil, errors.New("unexpected request")
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	name := filepath.Join(t.TempDir(), "cache.zip")
	source, stored, err := client.prepare(context.Background(), name, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.fetch(context.Background(), testCvelistID); err != nil {
		t.Fatal(err)
	}
	if err := source.close(); err != nil {
		t.Fatal(err)
	}
	if metadataCalls != 1 || downloads != 1 || stored.SHA256 == "" {
		t.Fatalf("metadata=%d downloads=%d stored=%+v", metadataCalls, downloads, stored)
	}
	for range 2 {
		source, next, err := client.prepare(context.Background(), name, nil)
		if err != nil {
			t.Fatal(err)
		}
		if next.ID != stored.ID {
			t.Fatal("resume changed snapshot")
		}
		if err := source.close(); err != nil {
			t.Fatal(err)
		}
	}
	if metadataCalls != 3 || downloads != 1 {
		t.Fatalf("matching cache was not reused: metadata=%d downloads=%d", metadataCalls, downloads)
	}
	if err := os.WriteFile(name, bytes.Repeat([]byte("x"), len(data)), 0o600); err != nil {
		t.Fatal(err)
	}
	source, _, err = client.prepare(context.Background(), name, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.close(); err != nil {
		t.Fatal(err)
	}
	if metadataCalls != 4 || downloads != 2 {
		t.Fatal("old archive was not replaced by a new download")
	}
	actual, err := os.ReadFile(name)
	if err != nil || !bytes.Equal(actual, data) {
		t.Fatalf("bad archive not replaced: %v", err)
	}
	files, err := os.ReadDir(filepath.Dir(name))
	if err != nil || len(files) != 1 {
		t.Fatalf("obsolete archives remain: %v %v", files, err)
	}
	// Older releases without a digest may reuse only an unchanged, verified asset.
	asset.Digest = ""
	source, _, err = client.prepare(context.Background(), name, stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.close(); err != nil {
		t.Fatal(err)
	}
	if metadataCalls != 5 || downloads != 2 {
		t.Fatal("unchanged asset without upstream digest was not reused")
	}
	asset.ID = 2
	source, _, err = client.prepare(context.Background(), name, stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.close(); err != nil {
		t.Fatal(err)
	}
	if metadataCalls != 6 || downloads != 3 {
		t.Fatal("changed asset without upstream digest incorrectly reused old file")
	}
}

func TestCVEListArchiveRejectsBadDownloadAndRedirect(t *testing.T) {
	data, asset := cvelistArchiveFixture(t)
	for _, kind := range []string{"digest", "truncated", "oversized", "redirect", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), "cache.zip")
			if err := os.WriteFile(name, []byte("previous cache"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			client := &cvelistArchiveClient{httpClient: &http.Client{Transport: cvelistRoundTrip(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "api.github.com" {
					t.Fatal("followed unsafe redirect")
				}
				body := append([]byte(nil), data...)
				status := 200
				headers := make(http.Header)
				switch kind {
				case "digest":
					body[0] = '!'
				case "truncated":
					body = body[:len(body)-1]
				case "oversized":
					body = append(body, 'x')
				case "redirect":
					status = 302
					headers.Set("Location", "https://example.test/asset")
				case "cancelled":
					cancel()
					return nil, context.Canceled
				}
				return &http.Response{StatusCode: status, ContentLength: -1, Header: headers, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})}}
			if err := client.download(ctx, name, asset, true); err == nil {
				t.Fatal("bad download accepted")
			}
			stored, err := os.ReadFile(name)
			if err != nil || string(stored) != "previous cache" {
				t.Fatalf("cache changed: %q %v", stored, err)
			}
			files, err := os.ReadDir(filepath.Dir(name))
			if err != nil || len(files) != 1 {
				t.Fatal("temporary download leaked")
			}
		})
	}
}

func TestCVEListZIPCheckpointUpgrade(t *testing.T) {
	for _, version := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			db := newCvelistTestDB(t)
			repo := repository.NewCVEListComponentsRepository(db)
			root := t.TempDir()
			record := entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}
			if err := db.Create(&record).Error; err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(root, "data/tmp/cvelist_components")
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			checkpoint := filepath.Join(dir, "job-1.checkpoint.json")
			if err := writeCvelistJSON(checkpoint, &cvelistCheckpoint{Version: version, Archive: testCvelistAsset(), Stats: cvelistStats{Created: 500}, After: testCvelistID, Failures: map[string]string{}}); err != nil {
				t.Fatal(err)
			}
			h := NewCVEListComponentsHandler(root, repo, nil, nil).(*cvelistComponentsHandler)
			calls := 0
			h.sourceFn = func(ctx context.Context, name string, previous *cvelistArchiveAsset, rps int, p service.ProgressReporter, _ cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
				return cvelistTestSource{fn: func(context.Context, string) (*cvelistSnapshot, error) { calls++; return &cvelistSnapshot{}, nil }}, testCvelistAsset(), nil
			}
			if err := h.Execute(context.Background(), entity.ScheduledJob{ID: 1, ConfigJSON: `{}`}, entity.ScheduledJobRun{ID: 1}, nil); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatal("old cursor skipped CVE")
			}
			state, err := readCvelistCheckpoint(checkpoint)
			if err != nil || state.Version != cvelistCheckpointVersion || state.Archive == nil || !state.Complete || state.Stats.Created != 0 {
				t.Fatalf("state=%+v err=%v", state, err)
			}
		})
	}
}

func TestCVEListChangedDownloadRestartsIncompleteCursor(t *testing.T) {
	db := newCvelistTestDB(t)
	record := entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}
	if err := db.Create(&record).Error; err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "data/tmp/cvelist_components")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	checkpoint := filepath.Join(dir, "job-1.checkpoint.json")
	old := testCvelistAsset()
	if err := writeCvelistJSON(checkpoint, &cvelistCheckpoint{Version: 2, After: testCvelistID, Archive: old, Failures: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	h := NewCVEListComponentsHandler(root, repository.NewCVEListComponentsRepository(db), nil, nil).(*cvelistComponentsHandler)
	calls := 0
	h.sourceFn = func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
		asset := testCvelistAsset()
		asset.SHA256 = strings.Repeat("1", 64)
		return cvelistTestSource{fn: func(context.Context, string) (*cvelistSnapshot, error) { calls++; return &cvelistSnapshot{}, nil }}, asset, nil
	}
	if err := h.Execute(context.Background(), entity.ScheduledJob{ID: 1, ConfigJSON: `{}`}, entity.ScheduledJobRun{ID: 2}, nil); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatal("changed archive retained old cursor and skipped an existing CVE")
	}
}

func TestCVEListArchiveMetadataValidation(t *testing.T) {
	_, asset := cvelistArchiveFixture(t)
	for _, body := range []string{
		`{"tag_name":"cve_2099-01-01_0000Z","assets":[]}`,
		strings.Replace(string(cvelistReleaseBody(t, asset)), asset.downloadURL(), "https://example.test/payload.zip", 1),
		strings.Replace(string(cvelistReleaseBody(t, asset)), asset.Name, "2099-01-01_delta_CVEs_at_0000Z.zip", 1),
	} {
		client := &cvelistArchiveClient{httpClient: &http.Client{Transport: cvelistRoundTrip(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}}
		if _, err := client.latest(context.Background()); err == nil {
			t.Fatal("invalid release accepted")
		}
	}
}

func TestCVEListZIPTaskDownloadsThenUpdatesComponents(t *testing.T) {
	db := newCvelistTestDB(t)
	ctx := context.Background()
	record := entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}
	if err := db.Create(&record).Error; err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	repo := repository.NewCVEListComponentsRepository(db)
	handler := NewCVEListComponentsHandler(root, repo, nil, nil).(*cvelistComponentsHandler)
	data, asset := cvelistArchiveFixture(t)
	requests := 0
	client := &cvelistArchiveClient{httpClient: &http.Client{Transport: cvelistRoundTrip(func(req *http.Request) (*http.Response, error) {
		requests++
		body := data
		if strings.HasSuffix(req.URL.Path, "/latest") {
			body = cvelistReleaseBody(t, asset)
		}
		return &http.Response{StatusCode: 200, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	handler.sourceFn = func(ctx context.Context, name string, previous *cvelistArchiveAsset, _ int, _ service.ProgressReporter, _ cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
		return client.prepare(ctx, name, previous)
	}
	job := entity.ScheduledJob{ID: 1, ConfigJSON: `{}`}
	if err := handler.Execute(ctx, job, entity.ScheduledJobRun{ID: 1}, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := repo.ListComponents(ctx, testCvelistID)
	if err != nil || len(rows) != 1 || !strings.Contains(string(rows[0].Versions), `"version":"1"`) {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	if requests != 2 {
		t.Fatalf("wanted metadata and one ZIP request, got %d", requests)
	}
	// A newer complete archive can remove an affected product; no individual HTTP request.
	data = makeCvelistTestZIP(t, cvelistTestEntry{testCvelistID + ".json", cvelistTestRecord(testCvelistID, `[{"product":"Example","versions":[{"version":"1","status":"unaffected"}]}]`)})
	hash := sha256.Sum256(data)
	asset.ID = 2
	asset.Release = "cve_2099-01-02_0000Z"
	asset.Name = "2099-01-02_all_CVEs_at_midnight.zip"
	asset.Size = int64(len(data))
	asset.Digest = "sha256:" + hex.EncodeToString(hash[:])
	if err := handler.Execute(ctx, job, entity.ScheduledJobRun{ID: 2}, nil); err != nil {
		t.Fatal(err)
	}
	rows, err = repo.ListComponents(ctx, testCvelistID)
	if err != nil || len(rows) != 0 || requests != 4 {
		t.Fatalf("rows=%+v requests=%d err=%v", rows, requests, err)
	}
	archivePath := filepath.Join(root, "data/tmp/cvelist_components/job-1.archive.zip")
	current, err := os.ReadFile(archivePath)
	if err != nil || !bytes.Equal(current, data) {
		t.Fatalf("new archive did not replace old contents: %v", err)
	}
	archives, err := filepath.Glob(filepath.Join(filepath.Dir(archivePath), "*.zip"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("old archive retained: %v %v", archives, err)
	}
}

func TestCVEListArchiveAPIFallbackAndCancelledDownload(t *testing.T) {
	data, asset := cvelistArchiveFixture(t)
	apiCalls, browserCalls := 0, 0
	client := &cvelistArchiveClient{httpClient: &http.Client{Transport: cvelistRoundTrip(func(req *http.Request) (*http.Response, error) {
		body := data
		status := 200
		switch {
		case strings.HasSuffix(req.URL.Path, "/latest"):
			body = cvelistReleaseBody(t, asset)
		case req.URL.Host == "api.github.com":
			apiCalls++
			status = 503
			body = nil
		case req.URL.Host == "github.com":
			browserCalls++
		default:
			t.Fatalf("unexpected host %s", req.URL.Host)
		}
		return &http.Response{StatusCode: status, ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	source, _, err := client.prepare(context.Background(), filepath.Join(t.TempDir(), "full.zip"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.close(); err != nil {
		t.Fatal(err)
	}
	if apiCalls != 3 || browserCalls != 1 {
		t.Fatalf("fallback requests %d %d", apiCalls, browserCalls)
	}
}
