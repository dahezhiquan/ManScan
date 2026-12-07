package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/logx"
	"ManScan/server/internal/pkg/portscan"
	"ManScan/server/internal/pkg/scanruntime"
)

func TestRunTaskPortScanFailureAndInterruption(t *testing.T) {
	// Keep subtests serial while capturing the production logger's stderr sink.
	for _, tc := range []struct {
		name, reason, status, event string
	}{
		{"initialization_failure", "主机发现初始化失败: fixture capture initialization denied", "failed", "task_failed"},
		{"callback_failure", "端口扫描结果超出任务范围", "failed", "task_failed"},
		{"internal_cancel_after_failure", "主机发现初始化失败: fixture capture initialization denied", "failed", "task_failed"},
		{"unexpected_context_cancel", "context canceled", "failed", "task_failed"},
		{"cancel_during_scan", "fixture scan stopped", "cancelled", "task_cancelled"},
		{"pause_during_scan", "fixture scan stopped", "paused", "task_paused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rootDir := t.TempDir()
			backendLog, err := os.Create(filepath.Join(rootDir, "backend.log"))
			if err != nil {
				t.Fatal(err)
			}
			stderr := os.Stderr
			os.Stderr = backendLog
			t.Cleanup(func() {
				os.Stderr = stderr
				if err := backendLog.Close(); err != nil {
					t.Error(err)
				}
			})
			runtimeDir := filepath.Join(rootDir, "data", "runtime")
			state, err := scanruntime.NewState(901, "task-901", "port-failure-test", 1, runtimeDir)
			if err != nil {
				t.Fatal(err)
			}
			defer state.Close()
			runtime := newScanTaskRuntime(state)
			repo := &scanTaskRepositoryStub{tasks: map[int64]*entity.ScanTask{
				901: {ID: 901, TaskNo: "task-901", Name: "port-failure-test", Status: "pending"},
			}}
			called := false
			svc := &scanTaskService{
				repository: repo,
				logger:     logx.New(),
				rootDir:    rootDir,
				runtimeDir: runtimeDir,
				states:     map[int64]*scanTaskRuntime{901: runtime},
				portScanner: portScannerStub{run: func(ctx context.Context, _ dto.PortScanConfig, _, _ []string, emit func(portscan.Finding) error) (portscan.Report, error) {
					called = true
					switch tc.name {
					case "internal_cancel_after_failure":
						return portscan.Report{}, errors.Join(errors.New(tc.reason), context.Canceled)
					case "unexpected_context_cancel":
						return portscan.Report{}, context.Canceled
					case "callback_failure":
						return portscan.Report{}, emit(portscan.Finding{IP: "192.0.2.2", Port: 443, Protocol: "tcp"})
					case "cancel_during_scan":
						runtime.RequestCancel()
					case "pause_during_scan":
						runtime.RequestPause()
					}
					return portscan.Report{}, errors.Join(errors.New(tc.reason), ctx.Err())
				}},
			}
			svc.runTask(901, &normalizedTaskRequest{
				Raw: dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{
					Enabled: true, ScanMode: "syn", PortMode: "full",
					HostDiscovery: true, DiscoveryMethods: []string{"icmp_echo"},
				}},
				CollectedTargets: []string{"192.0.2.1"},
			}, runtime)
			progress := state.SnapshotProgress()
			if !called || repo.tasks[901].Status != tc.status || !progress.Finished || progress.FinishedStatus != tc.status {
				t.Fatalf("called=%v status=%s progress=%+v, want %s", called, repo.tasks[901].Status, progress, tc.status)
			}
			terminalEvents := 0
			for _, event := range state.EventsSince(0, 100).Events {
				switch event.Type {
				case "task_failed", "task_cancelled", "task_paused", "task_finished":
					terminalEvents++
					if event.Type != tc.event || (tc.status == "failed" && (event.Level != "error" || !strings.Contains(event.Message, tc.reason))) {
						t.Fatalf("terminal event=%+v, want %s with reason %q", event, tc.event, tc.reason)
					}
				case "port_scan_completed", "port_scan_host_discovery_completed", "main_scan_skipped":
					t.Fatalf("incomplete scan emitted success event: %+v", event)
				}
			}
			if terminalEvents != 1 {
				t.Fatalf("terminal events=%d, want 1", terminalEvents)
			}
			backendOutput, err := os.ReadFile(backendLog.Name())
			if err != nil {
				t.Fatal(err)
			}
			if tc.status == "failed" {
				for _, want := range []string{`"level":"error"`, `"msg":"scan task execution failed"`, `"task_id":901`, `"failure_reason":`, tc.reason} {
					if !strings.Contains(string(backendOutput), want) {
						t.Fatalf("backend log missing %q: %s", want, backendOutput)
					}
				}
			} else if strings.Contains(string(backendOutput), `"msg":"scan task execution failed"`) {
				t.Fatalf("intentional interruption logged as failure: %s", backendOutput)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(state.LogFilePath), "port-scan-completed.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("incomplete scan saved completion checkpoint: %v", err)
			}
			if tc.status == "failed" {
				if !strings.Contains(progress.LastMessage, tc.reason) || progress.Requests != 0 {
					t.Fatalf("failure reason or request count lost: %+v", progress)
				}
				data, err := os.ReadFile(state.LogFilePath)
				if err != nil || !strings.Contains(string(data), tc.reason) {
					t.Fatalf("persisted failure missing reason %q: %v", tc.reason, err)
				}
			}
		})
	}
}
