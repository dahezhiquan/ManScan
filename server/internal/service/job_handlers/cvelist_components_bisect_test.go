package job_handlers

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
)

type cvelistBisectRepository struct {
	repository.CVEListComponentsRepository
	attempts *[]int
	limit    int
}

func (r *cvelistBisectRepository) WithTransaction(ctx context.Context, fn func(repository.CVEListComponentsRepository) error) error {
	return r.CVEListComponentsRepository.WithTransaction(ctx, func(tx repository.CVEListComponentsRepository) error {
		return fn(&cvelistBisectRepository{CVEListComponentsRepository: tx, attempts: r.attempts, limit: r.limit})
	})
}

func (r *cvelistBisectRepository) ListRecordStates(ctx context.Context, ids []string, lock bool) ([]entity.VulnerabilityIntelligenceRecord, error) {
	if lock {
		*r.attempts = append(*r.attempts, len(ids))
		if r.limit > 0 && len(ids) > r.limit {
			return nil, errors.New("test transaction group too large")
		}
	}
	return r.CVEListComponentsRepository.ListRecordStates(ctx, ids, lock)
}

func TestCVEListBatchBisect(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		total, badFrom, limit      int
		stop                       string
		attempts                   []int
		created, failed, processed int
	}{
		{name: "one bad CVE", total: 16, badFrom: 15, attempts: []int{16, 8, 8, 4, 4, 2, 2, 1, 1}, created: 15, failed: 1, processed: 16},
		{name: "odd group", total: 5, badFrom: 4, attempts: []int{5, 2, 3, 1, 2, 1, 1}, created: 4, failed: 1, processed: 5},
		{name: "all bad", total: 4, badFrom: 0, attempts: []int{4, 2, 1, 1, 2, 1, 1}, failed: 4, processed: 4},
		{name: "single bad", total: 1, badFrom: 0, attempts: []int{1}, failed: 1, processed: 1},
		{name: "group limit", total: 8, badFrom: 8, limit: 2, attempts: []int{8, 4, 2, 2, 4, 2, 2}, created: 8, processed: 8},
		{name: "cancel after commit", total: 8, badFrom: 8, limit: 4, stop: "cancel", attempts: []int{8, 4}, created: 4, processed: 4},
		{name: "report failure after commit", total: 8, badFrom: 8, limit: 4, stop: "report", attempts: []int{8, 4}, created: 4, processed: 4},
		{name: "report failure before retry", total: 8, badFrom: 8, limit: 4, stop: "retry report", attempts: []int{8}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newCvelistTestDB(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var ids []string
			snapshots := make(map[string]*cvelistSnapshot)
			for i := 0; i < tc.total; i++ {
				id := fmt.Sprintf("CVE-2099-%05d", 10000+i)
				ids = append(ids, id)
				if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: id}).Error; err != nil {
					t.Fatal(err)
				}
				for _, source := range []string{"cvelist", "vulnx"} {
					if err := db.Create(&entity.VulnerabilityIntelligenceComponent{Source: source, VulnerabilityID: id, ComponentKey: "old", Product: "Old"}).Error; err != nil {
						t.Fatal(err)
					}
				}
				product := "Good"
				if i >= tc.badFrom {
					product = "Bad"
				}
				snapshot, err := parseCvelistComponents(id, cvelistTestRecord(id, fmt.Sprintf(`[{"product":%q,"versions":[{"version":"1.0","status":"affected"}]}]`, product)))
				if err != nil {
					t.Fatal(err)
				}
				snapshots[id] = snapshot
			}
			if err := db.Exec(`CREATE TRIGGER fail_bad BEFORE INSERT ON manscan_vulnerability_intelligence_components WHEN NEW.product = 'Bad' BEGIN SELECT RAISE(ABORT, 'test bad component'); END`).Error; err != nil {
				t.Fatal(err)
			}
			var attempts []int
			repo := &cvelistBisectRepository{CVEListComponentsRepository: repository.NewCVEListComponentsRepository(db), attempts: &attempts, limit: tc.limit}
			state := &cvelistCheckpoint{ProgressTotal: int64(tc.total), Failures: map[string]string{}}
			reportErr := errors.New("test progress unavailable")
			sawSplit := false
			reporter := githubProgressFunc(func(_ context.Context, _, _ int64, phase, message string) error {
				if strings.Contains(message, "正在二分重试") {
					sawSplit = true
					if tc.stop == "retry report" {
						return reportErr
					}
				}
				if phase != "syncing" {
					return nil
				}
				// Check progress against committed data on another connection after each subgroup.
				var count int64
				if err := db.Raw("SELECT COUNT(*) FROM manscan_vulnerability_intelligence_components WHERE source = ? AND product = ?", "cvelist", "Good").Scan(&count).Error; err != nil {
					return err
				}
				if count != int64(state.Stats.Created) {
					return fmt.Errorf("visible=%d reported=%d", count, state.Stats.Created)
				}
				if tc.stop == "cancel" {
					cancel()
				}
				if tc.stop == "report" {
					return reportErr
				}
				return nil
			})
			h := &cvelistComponentsHandler{}
			source := cvelistTestSource{fn: func(_ context.Context, id string) (*cvelistSnapshot, error) { return snapshots[id], nil }}
			// One parser keeps input order deterministic for the split-size assertions.
			err := h.processBatch(ctx, repo, source, ids, 1, tc.total, state, reporter)
			var wantErr error
			if tc.stop == "cancel" {
				wantErr = context.Canceled
			} else if tc.stop != "" {
				wantErr = reportErr
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("err=%v want=%v", err, wantErr)
			}
			if !reflect.DeepEqual(attempts, tc.attempts) {
				t.Fatalf("attempts=%v want=%v", attempts, tc.attempts)
			}
			if tc.total > 1 && !sawSplit {
				t.Fatal("missing bisection progress")
			}
			if state.Stats.Created != tc.created || state.Stats.Deleted != int64(tc.created) || state.Stats.Processed != tc.processed || state.ProgressCurrent != int64(tc.processed) || len(state.Failures) != tc.failed {
				t.Fatalf("state=%+v", state)
			}
			for i, id := range ids {
				items, err := repo.ListComponents(context.Background(), id)
				want := "Old"
				if i < tc.created {
					want = "Good"
				}
				if err != nil || len(items) != 1 || items[0].Product != want {
					t.Fatalf("id=%s items=%+v err=%v", id, items, err)
				}
				if tc.failed > 0 && i >= tc.badFrom && !strings.Contains(state.Failures[id], "test bad component") {
					t.Fatalf("missing error for %s: %v", id, state.Failures)
				}
			}
			var other int64
			if err := db.Model(&entity.VulnerabilityIntelligenceComponent{}).Where("source = ? AND product = ?", "vulnx", "Old").Count(&other).Error; err != nil || other != int64(tc.total) {
				t.Fatalf("other source=%d err=%v", other, err)
			}
		})
	}
}
