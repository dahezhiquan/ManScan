package job_handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

func TestCVEListWriteBatchConfig(t *testing.T) {
	for _, raw := range []string{"", `{}`} {
		cfg, err := parseCvelistConfig(json.RawMessage(raw))
		if err != nil || cfg.WriteBatchSize != 100 {
			t.Fatalf("default config=%+v err=%v", cfg, err)
		}
	}
	for _, size := range []int{1, 500, 1000, 10000, 2147483647} {
		cfg, err := parseCvelistConfig(json.RawMessage(fmt.Sprintf(`{"write_batch_size":%d}`, size)))
		if err != nil || cfg.WriteBatchSize != size {
			t.Fatalf("size=%d config=%+v err=%v", size, cfg, err)
		}
	}
	for _, value := range []string{`0`, `-1`, `1.5`, `"500"`, `9223372036854775808`} {
		if _, err := parseCvelistConfig(json.RawMessage(`{"write_batch_size":` + value + `}`)); err == nil {
			t.Fatalf("accepted write_batch_size=%s", value)
		}
	}
}

// Observe successful transaction groups while retaining the real database writes.
type cvelistCommitObserver struct {
	repository.CVEListComponentsRepository
	groups *[]int
	count  int
}

func (r *cvelistCommitObserver) WithSyncLock(ctx context.Context, fn func(repository.CVEListComponentsRepository) error) error {
	return r.CVEListComponentsRepository.WithSyncLock(ctx, func(locked repository.CVEListComponentsRepository) error {
		return fn(&cvelistCommitObserver{CVEListComponentsRepository: locked, groups: r.groups})
	})
}

func (r *cvelistCommitObserver) WithTransaction(ctx context.Context, fn func(repository.CVEListComponentsRepository) error) error {
	var observed *cvelistCommitObserver
	err := r.CVEListComponentsRepository.WithTransaction(ctx, func(tx repository.CVEListComponentsRepository) error {
		observed = &cvelistCommitObserver{CVEListComponentsRepository: tx, groups: r.groups}
		return fn(observed)
	})
	if err == nil {
		*r.groups = append(*r.groups, observed.count)
	}
	return err
}

func (r *cvelistCommitObserver) ListRecordStates(ctx context.Context, ids []string, lock bool) ([]entity.VulnerabilityIntelligenceRecord, error) {
	if lock {
		r.count += len(ids)
	}
	return r.CVEListComponentsRepository.ListRecordStates(ctx, ids, lock)
}

func TestCVEListExecuteWriteBatchSize(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		total        int
		groups       []int
	}{
		{"default", `{"batch_size":1000}`, 201, []int{100, 100, 1}},
		{"larger transaction", `{"batch_size":1000,"write_batch_size":500}`, 501, []int{500, 1}},
		{"single CVE", `{"batch_size":1000,"write_batch_size":1}`, 3, []int{1, 1, 1}},
		{"read batch boundary", `{"batch_size":2,"write_batch_size":2147483647}`, 5, []int{2, 2, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := newCvelistTestDB(t)
			var records []entity.VulnerabilityIntelligenceRecord
			for i := 0; i < tc.total; i++ {
				records = append(records, entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: fmt.Sprintf("CVE-2099-%05d", 10000+i)})
			}
			if err := db.CreateInBatches(records, 100).Error; err != nil {
				t.Fatal(err)
			}
			var groups []int
			repo := &cvelistCommitObserver{CVEListComponentsRepository: repository.NewCVEListComponentsRepository(db), groups: &groups}
			h := NewCVEListComponentsHandler(t.TempDir(), repo, nil, nil).(*cvelistComponentsHandler)
			h.sourceFn = func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
				return cvelistTestSource{fn: func(_ context.Context, id string) (*cvelistSnapshot, error) {
					return parseCvelistComponents(id, cvelistTestRecord(id, `[{"product":"Example","versions":[{"version":"1.0","status":"affected"}]}]`))
				}}, testCvelistAsset(), nil
			}
			if err := h.Execute(context.Background(), entity.ScheduledJob{ID: 1, ConfigJSON: tc.config}, entity.ScheduledJobRun{ID: 1}, nil); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(groups, tc.groups) {
				t.Fatalf("committed groups=%v want=%v", groups, tc.groups)
			}
			var count int64
			if err := db.Model(&entity.VulnerabilityIntelligenceComponent{}).Where("source = ?", "cvelist").Count(&count).Error; err != nil || count != int64(tc.total) {
				t.Fatalf("committed components=%d want=%d err=%v", count, tc.total, err)
			}
		})
	}
}
