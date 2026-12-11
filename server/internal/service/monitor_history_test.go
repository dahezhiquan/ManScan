package service

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

type monitorHistoryFixture struct {
	repository.MonitorHistoryRepository
	mu                              sync.Mutex
	rows                            []entity.MonitorMetricSnapshot
	writes, cleanups                int
	failWrite, failRead, failDelete bool
	cutoff                          time.Time
}

func (r *monitorHistoryFixture) Create(ctx context.Context, row *entity.MonitorMetricSnapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes++
	if r.failWrite {
		return errors.New("private write detail")
	}
	copy := *row
	copy.ID = uint64(len(r.rows) + 1)
	r.rows = append(r.rows, copy)
	return ctx.Err()
}

func (r *monitorHistoryFixture) List(ctx context.Context, instance string, start, end time.Time, before uint64, limit int) ([]entity.MonitorMetricSnapshot, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failRead {
		return nil, errors.New("private read detail")
	}
	rows := []entity.MonitorMetricSnapshot{}
	for i := len(r.rows) - 1; i >= 0 && len(rows) < limit; i-- {
		row := r.rows[i]
		if row.InstanceID == instance && !row.CollectedAt.Before(start) && row.CollectedAt.Before(end) && (before == 0 || row.ID < before) {
			rows = append(rows, row)
		}
	}
	return rows, ctx.Err()
}

func (r *monitorHistoryFixture) DeleteBefore(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleanups++
	r.cutoff = cutoff
	if r.failDelete {
		return 0, errors.New("private delete detail")
	}
	return 0, ctx.Err()
}

func historyServiceFixture(repo repository.MonitorHistoryRepository) *monitorMetricService {
	sampler, _ := monitorSamplerFixture()
	sampler.options.History, sampler.options.InstanceID = repo, "alpha"
	return &monitorMetricService{sampler: sampler, storagePath: "example-data",
		memory: func(context.Context) (*mem.VirtualMemoryStat, error) {
			return &mem.VirtualMemoryStat{Total: 100, Available: 40}, nil
		},
		storage: func(context.Context, string) (*disk.UsageStat, error) {
			return &disk.UsageStat{Total: 100, Used: 50, Free: 50}, nil
		},
	}
}

func (r *monitorHistoryFixture) locked(fn func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fn()
}

func TestMonitorHistoryTenSecondSamplingAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		repo := &monitorHistoryFixture{}
		svc := historyServiceFixture(repo)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan struct{})
		go func() { svc.Run(ctx); close(done) }()
		synctest.Wait()
		repo.locked(func() {
			if repo.writes != 1 || repo.cleanups != 1 {
				t.Fatalf("startup writes=%d cleanups=%d", repo.writes, repo.cleanups)
			}
		})
		first, err := svc.List(ctx)
		if err != nil || len(first.Items) != 9 {
			t.Fatalf("snapshot=%+v err=%v", first, err)
		}
		time.Sleep(9 * time.Second)
		synctest.Wait()
		repo.locked(func() {
			if repo.writes != 1 {
				t.Fatal("sampled before 10 seconds")
			}
		})
		time.Sleep(time.Second)
		synctest.Wait()
		repo.locked(func() {
			if repo.writes != 2 || repo.rows[1].CollectedAt.Sub(repo.rows[0].CollectedAt) != 10*time.Second {
				t.Fatal("incorrect sampling interval")
			}
			repo.failWrite = true
		})
		time.Sleep(10 * time.Second)
		synctest.Wait()
		latest, err := svc.List(ctx)
		repo.locked(func() {
			if err != nil || !latest.CollectedAt.After(first.CollectedAt) || len(repo.rows) != 2 {
				t.Fatal("failed persistence stopped live sampling")
			}
			repo.failWrite = false
		})
		time.Sleep(40 * time.Second)
		synctest.Wait()
		repo.locked(func() {
			if repo.writes != 7 || len(repo.rows) != 6 || repo.cleanups != 2 {
				t.Fatalf("writes=%d saved=%d cleanups=%d", repo.writes, len(repo.rows), repo.cleanups)
			}
			if !repo.cutoff.Equal(time.Now().Add(-7 * 24 * time.Hour)) {
				t.Fatal("wrong retention cutoff")
			}
		})
		cancel()
		<-done
		svc.Run(context.Background()) // A completed runner must not start another sampling loop.
	})
}

func TestMonitorHistoryPagingRetentionAndValidation(t *testing.T) {
	now := time.Now().UTC()
	repo := &monitorHistoryFixture{}
	for _, row := range []entity.MonitorMetricSnapshot{
		{ID: 1, InstanceID: "alpha", CollectedAt: now.Add(-8 * 24 * time.Hour), Payload: `{"items":[]}`},
		{ID: 2, InstanceID: "alpha", CollectedAt: now.Add(-time.Hour), Payload: `{"value":18446744073709551615}`},
		{ID: 3, InstanceID: "alpha", CollectedAt: now.Add(-time.Minute), Payload: `{"items":[]}`},
		{ID: 4, InstanceID: "beta", CollectedAt: now.Add(-time.Minute), Payload: `{"items":[]}`},
	} {
		repo.rows = append(repo.rows, row)
	}
	svc := historyServiceFixture(repo)
	ctx := context.Background()
	query := dto.MonitorHistoryQuery{StartTime: now.Add(-30 * 24 * time.Hour).Format(time.RFC3339Nano), Limit: 1}
	page, err := svc.History(ctx, query)
	if err != nil || len(page.Items) != 1 || page.NextCursor != "3" {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	query.Cursor = page.NextCursor
	page, err = svc.History(ctx, query)
	if err != nil || len(page.Items) != 1 || page.NextCursor != "" || string(page.Items[0]) != `{"value":18446744073709551615}` {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	encoded, err := json.Marshal(page)
	if err != nil || !json.Valid(encoded) {
		t.Fatal("invalid history response")
	}
	for _, invalid := range []dto.MonitorHistoryQuery{
		{Limit: 101}, {Limit: -1}, {Cursor: "0"}, {Cursor: "-1"}, {Cursor: "18446744073709551616"},
		{StartTime: "not-a-time"}, {EndTime: "not-a-time"},
		{StartTime: now.Format(time.RFC3339), EndTime: now.Add(-time.Hour).Format(time.RFC3339)},
	} {
		if _, err := svc.History(ctx, invalid); !errors.Is(err, ErrMonitorHistoryParams) {
			t.Fatalf("query=%+v err=%v", invalid, err)
		}
	}
	page, err = svc.History(ctx, dto.MonitorHistoryQuery{StartTime: now.Add(-10 * 24 * time.Hour).Format(time.RFC3339), EndTime: now.Add(-8 * 24 * time.Hour).Format(time.RFC3339)})
	if err != nil || len(page.Items) != 0 {
		t.Fatal("expired data exposed")
	}
	repo.failRead = true
	if _, err := svc.History(ctx, dto.MonitorHistoryQuery{}); err == nil || err.Error() != "监控历史读取失败" {
		t.Fatal("read failure not handled safely")
	}
	repo.failRead, repo.failDelete = false, true
	if err := svc.pruneHistory(ctx, now); err == nil {
		t.Fatal("cleanup error ignored")
	}
	repo.failDelete = false
	repo.rows[2].Payload = "invalid-json"
	if _, err := svc.History(ctx, dto.MonitorHistoryQuery{}); err == nil {
		t.Fatal("corrupt history accepted")
	}
}
