package job_handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

func TestCVEListLocalUploadAndSync(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "nested"}[nested], func(t *testing.T) {
			db := newCvelistTestDB(t)
			if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}).Error; err != nil {
				t.Fatal(err)
			}
			repo := repository.NewCVEListComponentsRepository(db)
			root := t.TempDir()
			h := NewCVEListComponentsHandler(root, repo, nil, nil).(*cvelistComponentsHandler)
			h.sourceFn = func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
				t.Error("local execution attempted remote download")
				return nil, nil, errors.New("network disabled")
			}
			data, _ := cvelistArchiveFixture(t)
			if nested {
				data = makeCvelistTestZIP(t, cvelistTestEntry{"full.zip", data})
			}
			upload, err := h.UploadArchive(context.Background(), 1, bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if upload.Size != int64(len(data)) || upload.CVECount != 1 || !validCvelistSHA(upload.SHA256) {
				t.Fatalf("upload=%+v", upload)
			}
			before, err := repo.ListComponents(context.Background(), testCvelistID)
			if err != nil || len(before) != 0 {
				t.Fatal("upload must not write components", err)
			}
			config, err := json.Marshal(cvelistConfig{Source: "local", BatchSize: 5000, Concurrency: 5000, RequestsPerSecond: 2})
			if err != nil {
				t.Fatal(err)
			}
			keyID := int64(12) // Invalid/unavailable Key must be ignored in offline mode.
			job := entity.ScheduledJob{ID: 1, APIKeyID: &keyID, ConfigJSON: string(config)}
			for i := int64(1); i <= 2; i++ {
				if err := h.Execute(context.Background(), job, entity.ScheduledJobRun{ID: i}, nil); err != nil {
					t.Fatal(err)
				}
			}
			items, err := repo.ListComponents(context.Background(), testCvelistID)
			if err != nil || len(items) != 1 || items[0].Product != "Example" {
				t.Fatalf("items=%+v err=%v", items, err)
			}
			state, err := readCvelistCheckpoint(filepath.Join(root, "data/tmp/cvelist_components/job-1.checkpoint.json"))
			if err != nil || state.Archive.Source != "local" || state.Archive.SHA256 != upload.SHA256 {
				t.Fatalf("checkpoint=%+v err=%v", state, err)
			}
			if _, err := os.Stat(filepath.Join(root, "data/tmp/cvelist_components/job-1.archive.zip")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("offline execution wrote remote cache")
			}
			job.ID = 2
			if err := h.Execute(context.Background(), job, entity.ScheduledJobRun{ID: 3}, nil); err == nil {
				t.Fatal("another task used upload")
			}
			files, err := os.ReadDir(h.uploadDirectory(1))
			if err != nil || len(files) != 1 || files[0].Name() != cvelistLocalFilename {
				t.Fatalf("temporary files left: %v %v", files, err)
			}
		})
	}
}

func TestCVEListUploadRejectsInvalidAndCleansTemporary(t *testing.T) {
	h := NewCVEListComponentsHandler(t.TempDir(), nil, nil, nil).(*cvelistComponentsHandler)
	cases := [][]byte{nil, []byte("not a ZIP"), makeCvelistTestZIP(t, cvelistTestEntry{"../" + testCvelistID + ".json", []byte(`{}`)}), makeCvelistTestZIP(t, cvelistTestEntry{"readme.txt", []byte("no CVE")}), makeCvelistTestZIP(t, cvelistTestEntry{testCvelistID + ".json", []byte(`{}`)}, cvelistTestEntry{"other/" + testCvelistID + ".json", []byte(`{}`)})}
	for _, data := range cases {
		if _, err := h.UploadArchive(context.Background(), 1, bytes.NewReader(data)); !errors.Is(err, service.ErrInvalidJobArchive) {
			t.Fatalf("invalid ZIP accepted: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	data, _ := cvelistArchiveFixture(t)
	if _, err := h.UploadArchive(ctx, 1, bytes.NewReader(data)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel err=%v", err)
	}
	files, err := os.ReadDir(h.uploadDirectory(1))
	if err != nil || len(files) != 0 {
		t.Fatalf("temporary files left: %v %v", files, err)
	}
}

func TestCVEListLocalModeValidationAndSymlink(t *testing.T) {
	for _, raw := range []string{`{"source":"unknown"}`, `{"source":"local","archive_id":"../file"}`, `{"source":"remote","archive_id":"` + strings.Repeat("a", 32) + `"}`} {
		if _, err := parseCvelistConfig(json.RawMessage(raw)); err == nil {
			t.Fatal("invalid local configuration accepted", raw)
		}
	}
	cfg, err := parseCvelistConfig(json.RawMessage(`{}`))
	if err != nil || cfg.Source != "remote" {
		t.Fatal("default changed")
	}
	h := NewCVEListComponentsHandler(t.TempDir(), nil, nil, nil).(*cvelistComponentsHandler)
	data, _ := cvelistArchiveFixture(t)
	_, err = h.UploadArchive(context.Background(), 1, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(h.uploadDirectory(1), cvelistLocalFilename)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	outside := writeCvelistTestZIP(t, data)
	if err := os.Symlink(outside, file); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.prepareLocalArchive(context.Background(), 1, nil); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestCVEListFixedUploadReplacementKeepsActiveSource(t *testing.T) {
	h := NewCVEListComponentsHandler(t.TempDir(), nil, nil, nil).(*cvelistComponentsHandler)
	ctx := context.Background()
	first, _ := cvelistArchiveFixture(t)
	upload, err := h.UploadArchive(ctx, 1, bytes.NewReader(first))
	if err != nil {
		t.Fatal(err)
	}
	if upload.FileName != cvelistLocalFilename {
		t.Fatalf("filename=%s", upload.FileName)
	}
	source, oldAsset, err := h.prepareLocalArchive(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := source.close(); err != nil {
			t.Error(err)
		}
	}()
	next := makeCvelistTestZIP(t, cvelistTestEntry{testCvelistID + ".json", cvelistTestRecord(testCvelistID, `[{"product":"Replacement","versions":[{"version":"2","status":"affected"}]}]`)})
	if _, err := h.UploadArchive(ctx, 1, bytes.NewReader(next)); err != nil {
		t.Fatal(err)
	}
	old, err := source.fetch(ctx, testCvelistID)
	if err != nil || old.Components[0].Product != "Example" {
		t.Fatal("active source changed", err)
	}
	current, asset, err := h.prepareLocalArchive(ctx, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	newSnapshot, err := current.fetch(ctx, testCvelistID)
	if err != nil || newSnapshot.Components[0].Product != "Replacement" || asset.SHA256 == oldAsset.SHA256 {
		t.Fatal("replacement not visible", err)
	}
	if err := current.close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.UploadArchive(ctx, 1, strings.NewReader("broken ZIP")); err == nil {
		t.Fatal("invalid upload accepted")
	}
	retained, err := os.ReadFile(filepath.Join(h.uploadDirectory(1), cvelistLocalFilename))
	if err != nil || !bytes.Equal(retained, next) {
		t.Fatal("failed upload damaged existing ZIP", err)
	}
	if err := source.close(); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(h.uploadDirectory(1))
	if err != nil || len(files) != 1 || files[0].Name() != cvelistLocalFilename {
		t.Fatalf("files=%v err=%v", files, err)
	}
}
