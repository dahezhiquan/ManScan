package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/scanruntime"
)

func TestCollectTargetsExpandsCIDR(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		targets []string
		inline  string
		want    []string
	}{
		{
			name:    "IPv4 includes network and broadcast addresses",
			targets: []string{" 192.0.2.1/30 "},
			want:    []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"},
		},
		{
			name:    "overlapping networks and individual IPs preserve first occurrence",
			targets: []string{"192.0.2.1", "192.0.2.0/30", "192.0.2.3/30"},
			inline:  "192.0.2.2/31\n192.0.2.3\n198.51.100.7/32\n\n",
			want:    []string{"192.0.2.1", "192.0.2.0", "192.0.2.2", "192.0.2.3", "198.51.100.7"},
		},
		{
			name:   "IPv6 networks and single address",
			inline: "2001:db8::1/126\n2001:db8::3/128\n2001:db8::4/128",
			want:   []string{"2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4"},
		},
		{
			name:    "URL paths domains and explicit ports remain targets",
			targets: []string{"https://example.test/24", "192.0.2.10:8080", "example.test/", "https://192.0.2.10/30"},
			want:    []string{"https://example.test/24", "192.0.2.10:8080", "example.test", "https://192.0.2.10/30"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := collectTargets(tc.targets, tc.inline)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("targets = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCreateScanTaskPersistsExpandedCIDR(t *testing.T) {
	t.Parallel()
	repo := &scanTaskRepositoryStub{nextCreateID: 88}
	want := []string{"192.0.2.0", "192.0.2.1", "192.0.2.2", "192.0.2.3"}
	var capturedPlan *normalizedTaskRequest
	svc := &scanTaskService{
		repository: repo,
		runtimeDir: t.TempDir(),
		states:     map[int64]*scanTaskRuntime{},
		taskRunner: func(_ int64, plan *normalizedTaskRequest, runtime *scanTaskRuntime) {
			capturedPlan = plan
			t.Cleanup(runtime.state.Close)
			if runtime.state.TargetCount != len(want) {
				t.Fatalf("target count = %d, want %d", runtime.state.TargetCount, len(want))
			}
		},
	}
	created, err := svc.Create(context.Background(), dto.CreateScanTaskRequest{
		Targets: []string{"192.0.2.0/30"}, InlineTargetsList: "192.0.2.2/31\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.TargetCount != len(want) {
		t.Fatalf("create target count = %d, want %d", created.TargetCount, len(want))
	}
	if capturedPlan == nil || !slices.Equal(capturedPlan.CollectedTargets, want) {
		t.Fatalf("unexpected execution plan: %+v", capturedPlan)
	}
	if len(repo.createdTasks) != 1 || !slices.Equal(decodeJSONStringSlice(repo.createdTasks[0].Targets), want) {
		t.Fatalf("unexpected persisted targets: %+v", repo.createdTasks)
	}
	// Both persisted expanded targets and legacy CIDRs use the same restore path.
	for _, task := range []*entity.ScanTask{repo.createdTasks[0], {Targets: `["192.0.2.0/30"]`}} {
		restored, err := normalizedTaskRequestFromTask(task)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(restored.CollectedTargets, want) {
			t.Fatalf("restored targets = %v, want %v", restored.CollectedTargets, want)
		}
	}
}

func TestExecuteTaskPlanExpandsCIDRBeforePreflightAndExclusions(t *testing.T) {
	var mu sync.Mutex
	probed := make(map[string]bool)
	// A local proxy answers all probes without connecting to the example addresses.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		mu.Lock()
		probed[req.URL.Hostname()] = true
		mu.Unlock()
		if req.Method == http.MethodConnect {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if req.URL.Path != "" && req.URL.Path != "/" {
			t.Errorf("unexpected probe path %q", req.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer proxy.Close()
	rootDir := t.TempDir()
	scannerPath := filepath.Join(rootDir, "scanner")
	if err := os.WriteFile(scannerPath, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MANSCAN_SCANNER_BIN", scannerPath)
	disabled := false
	plan, err := normalizeCreateTaskRequest(dto.CreateScanTaskRequest{
		Targets:              []string{"192.0.2.0/31", "192.0.2.2-3"},
		ExcludeTargets:       []string{"192.0.2.0", "192.0.2.3/32"},
		PreflightFingerprint: &disabled,
		Proxy:                []string{proxy.URL}, ProbeConcurrency: 1, Timeout: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := scanruntime.NewState(88, "task-88", "cidr-scan", len(plan.CollectedTargets), filepath.Join(rootDir, "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	svc := &scanTaskService{rootDir: rootDir, assetDomainRepository: &assetDomainRepositoryStub{}}
	if err := svc.executeTaskPlan(plan, newScanTaskRuntime(state)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(probed) != 2 || !probed["192.0.2.1"] || !probed["192.0.2.2"] {
		t.Fatalf("probed hosts = %v, want only allowed individual IPs", probed)
	}
	contents, err := os.ReadFile(filepath.Join(filepath.Dir(state.LogFilePath), "targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "192.0.2.1\n192.0.2.2\n" {
		t.Fatalf("main scan targets = %q", contents)
	}
	for _, event := range state.EventsSince(0, 100).Events {
		if event.Type == "asset_domain_probe_finished" && strings.Contains(event.Message, "存活 2 个") {
			return
		}
	}
	t.Fatal("expected preflight to report two alive hosts")
}
