package job_handlers

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"gorm.io/gorm"
)

func TestCVEListBatchCommitVisibilityAndQueryCount(t *testing.T) {
	db := newCvelistTestDB(t)
	ctx := context.Background()
	var records []entity.VulnerabilityIntelligenceRecord
	var ids []string
	for i := 0; i < 250; i++ {
		id := fmt.Sprintf("CVE-2099-%05d", 10000+i)
		ids = append(ids, id)
		records = append(records, entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: id})
	}
	if err := db.CreateInBatches(records, 100).Error; err != nil {
		t.Fatal(err)
	}
	queries, inserts := 0, 0
	if err := db.Callback().Query().After("gorm:query").Register("batch_query_count", func(tx *gorm.DB) { queries++ }); err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Create().After("gorm:create").Register("batch_insert_count", func(tx *gorm.DB) { inserts++ }); err != nil {
		t.Fatal(err)
	}
	repo := repository.NewCVEListComponentsRepository(db)
	state := &cvelistCheckpoint{ProgressTotal: 250, Failures: map[string]string{}}
	source := cvelistTestSource{fn: func(_ context.Context, id string) (*cvelistSnapshot, error) {
		return parseCvelistComponents(id, cvelistTestRecord(id, `[{"product":"Example","defaultStatus":"affected"}]`))
	}}
	var visible []int
	reporter := githubProgressFunc(func(_ context.Context, _, _ int64, phase, _ string) error {
		if phase != "syncing" {
			return nil
		}
		// Raw read uses another pooled connection, outside the writer's transaction.
		var count int64
		if err := db.Raw("SELECT COUNT(*) FROM manscan_vulnerability_intelligence_components WHERE source = ?", "cvelist").Scan(&count).Error; err != nil {
			return err
		}
		if count != int64(state.Stats.Created) {
			return fmt.Errorf("counter=%d visible=%d", state.Stats.Created, count)
		}
		visible = append(visible, state.Stats.Created)
		return nil
	})
	h := &cvelistComponentsHandler{}
	if err := h.processBatch(ctx, repo, source, ids, 16, cvelistDefaultWriteBatchSize, state, reporter); err != nil {
		t.Fatal(err)
	}
	if state.Stats.Created != 250 || state.Stats.Processed != 250 || len(visible) < 3 {
		t.Fatalf("state=%+v visible=%v", state, visible)
	}
	if queries != 6 || inserts != 3 {
		t.Fatalf("wanted 2 bulk reads + 1 insert per group: reads=%d inserts=%d", queries, inserts)
	}
	t.Logf("250 CVEs: %d bulk reads, %d bulk inserts; committed progress %v", queries, inserts, visible)
	queries, inserts = 0, 0
	if err := h.processBatch(ctx, repo, source, ids, 16, cvelistDefaultWriteBatchSize, state, nil); err != nil {
		t.Fatal(err)
	}
	if state.Stats.Created != 250 || state.Stats.Unchanged != 250 || queries != 6 || inserts != 0 {
		t.Fatalf("repeat state=%+v reads=%d inserts=%d", state, queries, inserts)
	}
}

func TestCVEListBatchFailureRollsBackAndIsolatesCVE(t *testing.T) {
	db := newCvelistTestDB(t)
	ctx := context.Background()
	ids := []string{"CVE-2099-10001", "CVE-2099-10002"}
	for _, id := range ids {
		if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: id}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&entity.VulnerabilityIntelligenceComponent{Source: "cvelist", VulnerabilityID: id, ComponentKey: "old", Product: "Old"}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&entity.VulnerabilityIntelligenceComponent{Source: "vulnx", VulnerabilityID: id, ComponentKey: "other", Product: "Other"}).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec(`CREATE TRIGGER fail_batch BEFORE INSERT ON manscan_vulnerability_intelligence_components WHEN NEW.product = 'Bad' BEGIN SELECT RAISE(ABORT, 'test rollback'); END`).Error; err != nil {
		t.Fatal(err)
	}
	source := cvelistTestSource{fn: func(_ context.Context, id string) (*cvelistSnapshot, error) {
		product := "Good"
		if id == ids[1] {
			product = "Bad"
		}
		return parseCvelistComponents(id, cvelistTestRecord(id, fmt.Sprintf(`[{"product":%q,"defaultStatus":"affected"}]`, product)))
	}}
	repo := repository.NewCVEListComponentsRepository(db)
	state := &cvelistCheckpoint{Failures: map[string]string{}}
	h := &cvelistComponentsHandler{}
	if err := h.processBatch(ctx, repo, source, ids, 2, cvelistDefaultWriteBatchSize, state, nil); err != nil {
		t.Fatal(err)
	}
	if state.Stats.Created != 1 || state.Stats.Deleted != 1 || len(state.Failures) != 1 || state.Failures[ids[1]] == "" {
		t.Fatalf("state=%+v", state)
	}
	for i, id := range ids {
		items, err := repo.ListComponents(ctx, id)
		want := "Good"
		if i == 1 {
			want = "Old"
		}
		if err != nil || len(items) != 1 || items[0].Product != want {
			t.Fatalf("id=%s items=%+v err=%v", id, items, err)
		}
	}
	var count int64
	if err := db.Model(&entity.VulnerabilityIntelligenceComponent{}).Where("source = ?", "vulnx").Count(&count).Error; err != nil || count != 2 {
		t.Fatalf("other source=%d err=%v", count, err)
	}
}

func TestCVEListDatabaseWaitProgressCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reports := 0
	state := &cvelistCheckpoint{ProgressCurrent: 2500, ProgressTotal: 10000, Failures: map[string]string{}}
	reporter := githubProgressFunc(func(_ context.Context, current, total int64, phase, message string) error {
		reports++
		if current != 2500 || total != 10000 || phase != "writing" {
			t.Errorf("%d/%d %s", current, total, phase)
		}
		if reports == 2 {
			cancel()
		}
		return nil
	})
	started := time.Now()
	err := runCvelistOperation(ctx, reporter, state, "writing", "database wait", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	if !errors.Is(err, context.Canceled) || reports != 2 || time.Since(started) > 10*time.Second {
		t.Fatalf("err=%v reports=%d", err, reports)
	}
}

func TestCVEListBatchRejectsIncorrectInsertCount(t *testing.T) {
	db := newCvelistTestDB(t)
	if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Callback().Create().After("gorm:create").Register("wrong_affected_rows", func(tx *gorm.DB) { tx.RowsAffected = 0 }); err != nil {
		t.Fatal(err)
	}
	snapshot, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, `[{"product":"Example","defaultStatus":"affected"}]`))
	if err != nil {
		t.Fatal(err)
	}
	repo := repository.NewCVEListComponentsRepository(db)
	created, deleted, err := syncCvelistSnapshot(context.Background(), repo, testCvelistID, snapshot)
	if err == nil || created != 0 || deleted != 0 {
		t.Fatalf("created=%d deleted=%d err=%v", created, deleted, err)
	}
	items, err := repo.ListComponents(context.Background(), testCvelistID)
	if err != nil || len(items) != 0 {
		t.Fatalf("failed count check did not roll back: %+v %v", items, err)
	}
}

func TestCVEListBatchProgressFailureStopsWriting(t *testing.T) {
	db := newCvelistTestDB(t)
	if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}).Error; err != nil {
		t.Fatal(err)
	}
	snapshot, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, `[{"product":"Example","defaultStatus":"affected"}]`))
	if err != nil {
		t.Fatal(err)
	}
	repo := repository.NewCVEListComponentsRepository(db)
	state := &cvelistCheckpoint{Failures: map[string]string{}}
	want := errors.New("progress unavailable")
	reporter := githubProgressFunc(func(context.Context, int64, int64, string, string) error { return want })
	h := &cvelistComponentsHandler{}
	err = h.processBatch(context.Background(), repo, cvelistTestSource{fn: func(context.Context, string) (*cvelistSnapshot, error) { return snapshot, nil }}, []string{testCvelistID}, 1, cvelistDefaultWriteBatchSize, state, reporter)
	if !errors.Is(err, want) || len(state.Failures) != 0 || state.Stats.Created != 0 {
		t.Fatalf("state=%+v err=%v", state, err)
	}
	items, err := repo.ListComponents(context.Background(), testCvelistID)
	if err != nil || len(items) != 0 {
		t.Fatalf("reporter failure still wrote: %+v %v", items, err)
	}
}
