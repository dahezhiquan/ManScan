package service

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestCollectTargetsExpandsIPv4Range(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		targets []string
		inline  string
		want    []string
	}{
		{
			name:    "inclusive range and deduplication",
			targets: []string{" 192.0.2.161-163 ", "192.0.2.162"},
			inline:  "192.0.2.162-164\n192.0.2.164/31\n",
			want:    []string{"192.0.2.161", "192.0.2.162", "192.0.2.163", "192.0.2.164", "192.0.2.165"},
		},
		{
			name:    "zero and upper bound",
			targets: []string{"192.0.2.0-0", "192.0.2.254-255", "255.255.255.255-255"},
			want:    []string{"192.0.2.0", "192.0.2.254", "192.0.2.255", "255.255.255.255"},
		},
		{
			name:    "domains URLs and ports remain literal",
			targets: []string{"app-190.example.test", "https://example.test/161-190", "https://192.0.2.161-190", "192.0.2.161-190:8080"},
			want:    []string{"app-190.example.test", "https://example.test/161-190", "https://192.0.2.161-190", "192.0.2.161-190:8080"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := collectTargets(tc.targets, tc.inline)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("targets = %v, want %v", got, tc.want)
			}
		})
	}
	for _, value := range []string{"192.0.2.190-161", "192.0.2.161-256", "192.0.2.256-257", "192.0.2.1-99999999999999999999999"} {
		t.Run(value, func(t *testing.T) {
			for _, request := range []dto.CreateScanTaskRequest{
				{Targets: []string{value}}, {InlineTargetsList: value},
			} {
				if _, err := normalizeCreateTaskRequest(request); err == nil {
					t.Fatal("expected invalid range to be rejected")
				}
			}
		})
	}
}

func TestIPv4RangeTaskTargetsAndCounts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "tasks.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.ScanTask{}, &entity.ScanTaskResult{}); err != nil {
		t.Fatal(err)
	}
	// Match the task_id uniqueness defined by the production SQL migration.
	if err := db.Exec("CREATE UNIQUE INDEX uk_task_result_task_id ON manscan_task_results(task_id)").Error; err != nil {
		t.Fatal(err)
	}
	repo := repository.NewScanTaskRepository(db)
	want := make([]string, 0, 30)
	for last := 161; last <= 190; last++ {
		want = append(want, fmt.Sprintf("192.0.2.%d", last))
	}
	svc := &scanTaskService{
		repository: repo, runtimeDir: t.TempDir(), states: map[int64]*scanTaskRuntime{},
		taskRunner: func(_ int64, plan *normalizedTaskRequest, runtime *scanTaskRuntime) {
			t.Cleanup(func() {
				runtime.closeResultQueues()
				runtime.state.Close()
			})
			if !slices.Equal(plan.CollectedTargets, want) || !slices.Equal(plan.Raw.Targets, want) {
				t.Fatalf("unexpected execution targets: %+v", plan)
			}
			if got := runtime.state.SnapshotResultSummary().TargetCount; got != 30 {
				t.Fatalf("runtime target count = %d, want 30", got)
			}
		},
	}
	created, err := svc.Create(ctx, dto.CreateScanTaskRequest{
		Targets:           []string{"192.0.2.161-190", "192.0.2.162/31"},
		InlineTargetsList: "192.0.2.170-180\n192.0.2.161\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.TargetCount != 30 {
		t.Fatalf("create target count = %d, want 30", created.TargetCount)
	}
	stored, err := repo.FindByID(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(decodeJSONStringSlice(stored.Targets), want) {
		t.Fatalf("stored targets = %s", stored.Targets)
	}
	checkViews := func() {
		t.Helper()
		config, err := svc.GetConfig(ctx, created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(config.Config.Targets, want) || config.Task.TargetCount != 30 {
			t.Fatalf("unexpected config: %+v", config)
		}
		detail, err := svc.Get(ctx, created.ID)
		if err != nil {
			t.Fatal(err)
		}
		if detail.Task.TargetCount != 30 {
			t.Fatalf("detail target count = %d", detail.Task.TargetCount)
		}
		page, err := svc.List(ctx, dto.ListScanTasksQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Items) != 1 || page.Items[0].TargetCount != 30 {
			t.Fatalf("unexpected task list: %+v", page.Items)
		}
	}
	checkViews()
	runtime := svc.getRuntime(created.ID)
	now := time.Now()
	result := toScanTaskResult(created.ID, stored.Name, &now, now, runtime.state.SnapshotResultSummary())
	if result.TargetCount != 30 {
		t.Fatalf("persisted result target count = %d", result.TargetCount)
	}
	if err := repo.UpsertResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	delete(svc.states, created.ID)
	checkViews() // Persisted statistics must agree when no runtime state is available.
	// Simulate older statistics to verify resume retains the newly expanded count.
	result.TargetCount = 1
	if err := repo.UpsertResult(ctx, result); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateStatus(ctx, created.ID, "paused", &now, &now); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Resume(ctx, created.ID); err != nil {
		t.Fatal(err)
	}
	checkViews()
	rescanned, err := svc.Rescan(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if rescanned.TargetCount != 30 {
		t.Fatalf("rescan target count = %d, want 30", rescanned.TargetCount)
	}
}
