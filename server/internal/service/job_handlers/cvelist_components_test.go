package job_handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

const testCvelistID = "CVE-2099-10001"

func cvelistTestRecord(id, affected string) []byte {
	return []byte(`{"dataType":"CVE_RECORD","dataVersion":"5.2","cveMetadata":{"cveId":"` + id + `","state":"PUBLISHED"},"containers":{"cna":{"affected":` + affected + `},"adp":[{"affected":[{"product":"ADP only","defaultStatus":"affected"}]}]}}`)
}

func TestCVEListComponentsFiltering(t *testing.T) {
	for _, tc := range []struct {
		name, affected string
		count          int
		fail           bool
	}{
		{"exact", `[{"product":"Example","versions":[{"version":"7.0.0","status":"affected"}],"defaultStatus":"unaffected"}]`, 1, false},
		{"blank product", `[{"product":" \t","packageName":"example","defaultStatus":"affected"},{"defaultStatus":"affected"}]`, 0, false},
		{"unknown", `[{"product":"Example","versions":[{"version":"1","status":"unknown"}]}]`, 0, false},
		{"unaffected", `[{"product":"Example","versions":[{"version":"1","status":"unaffected"}]}]`, 0, false},
		{"no versions", `[{"product":"Example"}]`, 0, false},
		{"default affected with exception", `[{"product":"Example","defaultStatus":"affected","versions":[{"version":"1","status":"unaffected"}]}]`, 1, false},
		{"all unaffected exception", `[{"product":"Example","defaultStatus":"affected","versions":[{"version":"*","status":"unaffected"}]}]`, 0, false},
		{"range changes", `[{"product":"Example","versions":[{"version":"1.0","lessThan":"3.0","versionType":"custom","status":"unaffected","changes":[{"at":"2.0","status":"affected"}]}]}]`, 1, false},
		{"change overrides start", `[{"product":"Example","versions":[{"version":"1.0","lessThan":"3.0","versionType":"custom","status":"affected","changes":[{"at":"1.0","status":"unaffected"}]}]}]`, 0, false},
		{"semver equivalent start override", `[{"product":"Example","versions":[{"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected","changes":[{"at":"v1.0.0","status":"unaffected"}]}]}]`, 0, false},
		{"empty range", `[{"product":"Example","versions":[{"version":"1","lessThan":"1","versionType":"custom","status":"affected"}]}]`, 0, true},
		{"missing version type", `[{"product":"Example","versions":[{"version":"1","lessThan":"3","status":"affected"}]}]`, 0, true},
		{"invalid status", `[{"product":"Example","versions":[{"version":"1","status":"maybe"}]}]`, 0, true},
		{"invalid changes", `[{"product":"Example","versions":[{"version":"1","status":"affected","changes":[{"at":"2","status":"unaffected"}]}]}]`, 0, true},
		{"same product separate vendors", `[{"vendor":"Example A","product":"Example","defaultStatus":"affected"},{"vendor":"Example B","product":"Example","defaultStatus":"affected"}]`, 2, false},
		{"duplicate canonical object", `[{"product":"Example","defaultStatus":"affected"},{"defaultStatus":"affected","product":"Example"}]`, 1, false},
		{"empty snapshot ignores ADP", `[]`, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, tc.affected))
			if tc.fail {
				if err == nil {
					t.Fatal("wanted validation error")
				}
				return
			}
			if err != nil || len(got.Components) != tc.count {
				t.Fatalf("snapshot=%+v err=%v", got, err)
			}
		})
	}
	for _, body := range [][]byte{
		cvelistTestRecord("CVE-2099-99999", `[]`),
		[]byte(`{"dataType":"CVE_RECORD","dataVersion":"5.2","cveMetadata":{"cveId":"` + testCvelistID + `","state":"PUBLISHED"},"containers":{"cna":{}}}`),
		[]byte(`null`),
	} {
		if _, err := parseCvelistComponents(testCvelistID, body); err == nil {
			t.Fatal("incomplete record accepted")
		}
	}
}

func TestCVEListPreservesExceptionsAndConstraints(t *testing.T) {
	body := cvelistTestRecord(testCvelistID, `[{"product":"Example","defaultStatus":"affected","platforms":["example-os"],"versions":[{"version":"2.4.3","status":"unaffected"}]}]`)
	body = []byte(strings.Replace(string(body), `"cna":{"affected"`, `"cna":{"configurations":[{"lang":"en","value":"feature enabled"}],"affected"`, 1))
	got, err := parseCvelistComponents(testCvelistID, body)
	if err != nil {
		t.Fatal(err)
	}
	var versions []map[string]string
	if err := json.Unmarshal(got.Components[0].Versions, &versions); err != nil {
		t.Fatal(err)
	}
	if versions[0]["status"] != "unaffected" || !strings.Contains(string(got.Components[0].AffectedRaw), "feature enabled") || !strings.Contains(string(got.Components[0].AffectedRaw), "example-os") {
		t.Fatal("lost applicability conditions")
	}
}

type cvelistRoundTrip func(*http.Request) (*http.Response, error)

func (f cvelistRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newCvelistTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "cvelist.db")), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.VulnerabilityIntelligenceRecord{}, &entity.VulnerabilityIntelligenceComponent{}, &entity.VulnerabilityIntelligenceArticle{}, &entity.VulnerabilityIntelligencePOC{}, &entity.VulnerabilityIntelligenceShodanExposure{}); err != nil {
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
	return db
}

func TestCVEListSnapshotTransactionsAndVulnxIsolation(t *testing.T) {
	ctx := context.Background()
	db := newCvelistTestDB(t)
	repo := repository.NewCVEListComponentsRepository(db)
	vulnx := repository.NewVulnerabilityIntelligenceRepository(db)
	bundle := &repository.VulnerabilityIntelligenceBundle{
		Record:     &entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID},
		Components: []entity.VulnerabilityIntelligenceComponent{{Product: "Example"}},
	}
	if err := vulnx.Replace(ctx, bundle); err != nil {
		t.Fatal(err)
	}
	snapshot, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, `[{"product":"Example","versions":[{"version":"1","status":"affected"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	created, deleted, err := syncCvelistSnapshot(ctx, repo, testCvelistID, snapshot)
	if err != nil || created != 1 || deleted != 0 {
		t.Fatalf("%d %d %v", created, deleted, err)
	}
	first, err := repo.ListComponents(ctx, testCvelistID)
	if err != nil {
		t.Fatal(err)
	}
	created, deleted, err = syncCvelistSnapshot(ctx, repo, testCvelistID, snapshot)
	second, readErr := repo.ListComponents(ctx, testCvelistID)
	if err != nil || readErr != nil || created != 0 || deleted != 0 || !reflect.DeepEqual(first, second) {
		t.Fatal("not idempotent")
	}
	if err := vulnx.Replace(ctx, bundle); err != nil {
		t.Fatal(err)
	}
	kept, err := repo.ListComponents(ctx, testCvelistID)
	if err != nil || !reflect.DeepEqual(first, kept) {
		t.Fatal("VulnX erased CNA data")
	}
	updated, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, `[{"product":"Example","versions":[{"version":"2","status":"affected"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec(`CREATE TRIGGER fail_cvelist BEFORE INSERT ON manscan_vulnerability_intelligence_components WHEN NEW.source = 'cvelist' BEGIN SELECT RAISE(ABORT, 'test rollback'); END`).Error; err != nil {
		t.Fatal(err)
	}
	if _, _, err := syncCvelistSnapshot(ctx, repo, testCvelistID, updated); err == nil {
		t.Fatal("wanted rollback")
	}
	kept, err = repo.ListComponents(ctx, testCvelistID)
	if err != nil || !reflect.DeepEqual(first, kept) {
		t.Fatal("failed write changed old snapshot")
	}
	if err := db.Exec(`DROP TRIGGER fail_cvelist`).Error; err != nil {
		t.Fatal(err)
	}
	created, deleted, err = syncCvelistSnapshot(ctx, repo, testCvelistID, updated)
	if err != nil || created != 1 || deleted != 1 {
		t.Fatalf("replacement %d %d %v", created, deleted, err)
	}
	_, deleted, err = syncCvelistSnapshot(ctx, repo, testCvelistID, &cvelistSnapshot{})
	if err != nil || deleted != 1 {
		t.Fatalf("empty snapshot %d %v", deleted, err)
	}
	if _, _, err := syncCvelistSnapshot(ctx, repo, testCvelistID, snapshot); err != nil {
		t.Fatal(err)
	}
	_, deleted, err = syncCvelistSnapshot(ctx, repo, testCvelistID, &cvelistSnapshot{Rejected: true})
	if err != nil || deleted != 1 {
		t.Fatalf("rejected %d %v", deleted, err)
	}
	var record entity.VulnerabilityIntelligenceRecord
	if err := db.First(&record).Error; err != nil || record.VulnStatus == nil || *record.VulnStatus != "rejected" {
		t.Fatalf("record=%+v %v", record, err)
	}
	var count int64
	if err := db.Model(&entity.VulnerabilityIntelligenceComponent{}).Where("source = ?", "vulnx").Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("lost VulnX %d %v", count, err)
	}
}

func TestCVEListTaskResumeAndRejectedFiltering(t *testing.T) {
	db := newCvelistTestDB(t)
	ctx := context.Background()
	rejected := " ReJeCtEd "
	for _, r := range []entity.VulnerabilityIntelligenceRecord{
		{Source: "vulnx", VulnerabilityID: testCvelistID},
		{Source: "other", VulnerabilityID: testCvelistID},
		{Source: "vulnx", VulnerabilityID: "CVE-2099-10002"},
		{Source: "vulnx", VulnerabilityID: "CVE-2099-10003", VulnStatus: &rejected},
		{Source: "other", VulnerabilityID: "CVE-2099-10003"},
		{Source: "avd", VulnerabilityID: "AVD-2099-10004"},
	} {
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}
	repo := repository.NewCVEListComponentsRepository(db)
	ids, err := repo.ListIDs(ctx, "", 1)
	if err != nil || !reflect.DeepEqual(ids, []string{testCvelistID}) {
		t.Fatalf("first page=%v err=%v", ids, err)
	}
	ids, err = repo.ListIDs(ctx, ids[0], 20)
	if err != nil || !reflect.DeepEqual(ids, []string{"CVE-2099-10002"}) {
		t.Fatalf("next page=%v err=%v", ids, err)
	}
	root := t.TempDir()
	handler := NewCVEListComponentsHandler(root, repo, nil, nil).(*cvelistComponentsHandler)
	var mu sync.Mutex
	calls := map[string]int{}
	fail := true
	handler.sourceFn = func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
		return cvelistTestSource{fn: func(ctx context.Context, id string) (*cvelistSnapshot, error) {
			mu.Lock()
			calls[id]++
			mu.Unlock()
			if id == "CVE-2099-10002" && fail {
				return nil, errors.New("missing from ZIP")
			}
			return parseCvelistComponents(id, cvelistTestRecord(id, `[{"product":"Example","versions":[{"version":"1","status":"affected"}]}]`))
		}}, testCvelistAsset(), nil
	}
	job := entity.ScheduledJob{ID: 1, ConfigJSON: `{"batch_size":1,"concurrency":5000,"requests_per_second":10}`}
	if err := handler.Execute(ctx, job, entity.ScheduledJobRun{ID: 1}, nil); err != nil {
		t.Fatalf("partial success must succeed: %v", err)
	}
	checkpoint := filepath.Join(root, "data/tmp/cvelist_components/job-1.checkpoint.json")
	state, err := readCvelistCheckpoint(checkpoint)
	if err != nil || len(state.Failures) != 1 {
		t.Fatalf("checkpoint=%+v %v", state, err)
	}
	fail = false
	if err := handler.Execute(ctx, job, entity.ScheduledJobRun{ID: 2}, nil); err != nil {
		t.Fatal(err)
	}
	if calls[testCvelistID] != 2 || calls["CVE-2099-10002"] != 2 || calls["CVE-2099-10003"] != 0 {
		t.Fatalf("calls=%v", calls)
	}
	completed, err := readCvelistCheckpoint(checkpoint)
	if err != nil || !completed.Complete || completed.Archive == nil {
		t.Fatalf("completed cache checkpoint: %+v %v", completed, err)
	}
	if err := handler.Execute(ctx, job, entity.ScheduledJobRun{ID: 3}, nil); err != nil {
		t.Fatal(err)
	}
	if calls[testCvelistID] != 3 {
		t.Fatal("next cycle did not refresh existing CVE")
	}
}

func TestCVEListConfigValidation(t *testing.T) {
	for _, raw := range []string{`null`, `[]`, `{"concurrency":0}`, `{"concurrency":-1}`, `{"concurrency":1.5}`, `{"concurrency":"5000"}`, `{"concurrency":9223372036854775808}`, `{"requests_per_second":100}`, `{"batch_size":0}`, `{"batch_size":-1}`, `{"batch_size":1.5}`, `{"batch_size":"5000"}`, `{"batch_size":9223372036854775808}`, `{"url":"https://example.test"}`, `{} {}`} {
		if _, err := parseCvelistConfig(json.RawMessage(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	for _, concurrency := range []int{9, 5000, 2147483647} {
		raw, err := json.Marshal(map[string]int{"concurrency": concurrency})
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := parseCvelistConfig(raw)
		if err != nil || cfg.Concurrency != concurrency {
			t.Fatalf("concurrency=%d config=%+v err=%v", concurrency, cfg, err)
		}
	}
}

func TestCVEListLargeBatchConfig(t *testing.T) {
	for _, source := range []string{"local", "remote"} {
		for _, batchSize := range []int{1001, 5000, 2147483647} {
			raw, err := json.Marshal(cvelistConfig{Source: source, BatchSize: batchSize, Concurrency: 5000, RequestsPerSecond: 2})
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := parseCvelistConfig(raw)
			if err != nil || cfg.BatchSize != batchSize || cfg.Concurrency != 5000 || cfg.Source != source {
				t.Fatalf("config=%s parsed=%+v err=%v", raw, cfg, err)
			}
		}
	}
}

func TestCVEListRejectsInvalidSemverRanges(t *testing.T) {
	for _, versions := range []string{
		`[{"version":"3.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected"}]`,
		`[{"version":"1.0.0","lessThan":"2.0.0","versionType":"semver","status":"affected","changes":[{"at":"3.0.0","status":"unaffected"}]}]`,
		`[{"version":"1.0.0","lessThan":"3.0.0","versionType":"semver","status":"affected","changes":[{"at":"2.0.0","status":"unaffected"},{"at":"1.5.0","status":"affected"}]}]`,
	} {
		if _, err := hasCvelistAffectedVersions(nil, json.RawMessage(versions)); err == nil {
			t.Fatalf("accepted invalid range: %s", versions)
		}
	}
}

func TestCVEListInterruptedResumeAndParseFailurePreservation(t *testing.T) {
	db := newCvelistTestDB(t)
	for _, id := range []string{testCvelistID, "CVE-2099-10002"} {
		r := entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: id}
		if err := db.Create(&r).Error; err != nil {
			t.Fatal(err)
		}
	}
	repo := repository.NewCVEListComponentsRepository(db)
	root := t.TempDir()
	handler := NewCVEListComponentsHandler(root, repo, nil, nil).(*cvelistComponentsHandler)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupt := true
	malformed := false
	calls := make(map[string]int)
	handler.sourceFn = func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
		return cvelistTestSource{fn: func(ctx context.Context, id string) (*cvelistSnapshot, error) {
			calls[id]++
			if interrupt && id == "CVE-2099-10002" {
				cancel()
				return nil, context.Canceled
			}
			body := cvelistTestRecord(id, `[{"product":"Example","versions":[{"version":"1","status":"affected"}]}]`)
			if malformed {
				body = cvelistTestRecord(id, `[{"product":"Example","versions":[{"version":"1"}]}]`)
			}
			return parseCvelistComponents(id, body)
		}}, testCvelistAsset(), nil
	}
	job := entity.ScheduledJob{ID: 1, ConfigJSON: `{"batch_size":1,"concurrency":1,"requests_per_second":10}`}
	if err := handler.Execute(ctx, job, entity.ScheduledJobRun{ID: 1}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel=%v", err)
	}
	state, err := readCvelistCheckpoint(filepath.Join(root, "data/tmp/cvelist_components/job-1.checkpoint.json"))
	if err != nil || state.After != testCvelistID || state.Complete {
		t.Fatalf("checkpoint=%+v err=%v", state, err)
	}
	interrupt = false
	if err := handler.Execute(context.Background(), job, entity.ScheduledJobRun{ID: 2}, nil); err != nil {
		t.Fatal(err)
	}
	if calls[testCvelistID] != 1 || calls["CVE-2099-10002"] != 2 {
		t.Fatalf("resume calls=%v", calls)
	}
	before, err := repo.ListComponents(context.Background(), testCvelistID)
	if err != nil || len(before) != 1 {
		t.Fatal(err)
	}
	malformed = true
	if err := handler.Execute(context.Background(), job, entity.ScheduledJobRun{ID: 3}, nil); err == nil {
		t.Fatal("malformed snapshot succeeded")
	}
	after, err := repo.ListComponents(context.Background(), testCvelistID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("parse failure erased existing data: %v", err)
	}
}

type cvelistTestSource struct {
	fn func(context.Context, string) (*cvelistSnapshot, error)
}

func (s cvelistTestSource) fetch(ctx context.Context, id string) (*cvelistSnapshot, error) {
	return s.fn(ctx, id)
}
func (s cvelistTestSource) close() error { return nil }
func testCvelistAsset() *cvelistArchiveAsset {
	return &cvelistArchiveAsset{ID: 1, Release: "cve_2099-01-01_0000Z", Name: "2099-01-01_all_CVEs_at_midnight.zip", Size: 1, SHA256: strings.Repeat("0", 64)}
}

func TestCVEListSkipsPlaceholderProducts(t *testing.T) {
	for _, product := range []string{"n/a", "N/A", " N/a ", "unknown", "UNKNOWN", "\tUnknown\n", "Example Unknown", "n/a-product"} {
		t.Run(product, func(t *testing.T) {
			encoded, err := json.Marshal(product)
			if err != nil {
				t.Fatal(err)
			}
			affected := `[{"product":` + string(encoded) + `,"versions":[{"version":"1","status":"affected"}]},{"product":"Example","defaultStatus":"affected"}]`
			snapshot, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, affected))
			if err != nil {
				t.Fatal(err)
			}
			placeholder := product != "Example Unknown" && product != "n/a-product"
			if placeholder {
				if len(snapshot.Components) != 1 || snapshot.Components[0].Product != "Example" || snapshot.EmptyProducts != 1 {
					t.Fatalf("placeholder not skipped: %+v", snapshot)
				}
			} else if len(snapshot.Components) != 2 || snapshot.EmptyProducts != 0 {
				t.Fatalf("real product filtered: %+v", snapshot)
			}
		})
	}
}

func TestCVEListSyncRemovesOldPlaceholderProducts(t *testing.T) {
	db := newCvelistTestDB(t)
	ctx := context.Background()
	if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}).Error; err != nil {
		t.Fatal(err)
	}
	for _, item := range []entity.VulnerabilityIntelligenceComponent{
		{VulnerabilityID: testCvelistID, Source: "cvelist", ComponentKey: strings.Repeat("a", 64), Product: "n/a"},
		{VulnerabilityID: testCvelistID, Source: "cvelist", ComponentKey: strings.Repeat("b", 64), Product: "unknown"},
		{VulnerabilityID: testCvelistID, Source: "vulnx", ComponentKey: strings.Repeat("c", 64), Product: "Example preserved"},
	} {
		if err := db.Create(&item).Error; err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, `[{"product":"N/A","defaultStatus":"affected"},{"product":"unknown","defaultStatus":"affected"}]`))
	if err != nil {
		t.Fatal(err)
	}
	created, deleted, err := syncCvelistSnapshot(ctx, repository.NewCVEListComponentsRepository(db), testCvelistID, snapshot)
	if err != nil || created != 0 || deleted != 2 {
		t.Fatalf("created=%d deleted=%d err=%v", created, deleted, err)
	}
	var remaining []entity.VulnerabilityIntelligenceComponent
	if err := db.Where("vulnerability_id = ?", testCvelistID).Find(&remaining).Error; err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].Source != "vulnx" {
		t.Fatalf("other source modified: %+v", remaining)
	}
}
