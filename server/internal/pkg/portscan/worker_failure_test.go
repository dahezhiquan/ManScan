package portscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
)

func TestPortScanWorkerFailureDoesNotBecomeCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("subprocess fixtures require /bin/sh")
	}
	for _, tc := range []struct {
		name, script, want string
	}{
		{"initialization", `printf '%s\n' '{"kind":"error","error":"主机发现初始化失败: fixture capture initialization denied"}'` + "\nexit 1\n", "fixture capture initialization denied"},
		{"malformed_json", "printf 'invalid worker output\\n'\nexit 1\n", "端口扫描工作进程输出无效"},
		{"oversized_event", "head -c 1048577 /dev/zero | tr '\\000' x\nprintf '\\n'\n", "token too long"},
		{"unknown_event", `printf '%s\n' '{"kind":"unexpected"}'` + "\n", "未知端口扫描事件"},
		{"missing_result", `printf '%s\n' '{"kind":"finding"}'` + "\n", "端口扫描结果为空"},
		{"process_exit", "exit 7\n", "exit status 7"},
		{"missing_completion", "exit 0\n", "端口扫描工作进程未报告完成"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "worker")
			if err := os.WriteFile(path, []byte("#!/bin/sh\ncat >/dev/null\n"+tc.script), 0o700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := (&workerScanner{executable: path}).Scan(ctx, dto.PortScanConfig{Enabled: true}, []string{"192.0.2.1"}, nil, func(Finding) error {
				t.Error("failed worker emitted a finding")
				return nil
			}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				t.Fatalf("failure misclassified: error=%v caller=%v want=%q", err, ctx.Err(), tc.want)
			}
		})
	}
}

func TestPortScanWorkerSDKErrorDoesNotBecomeCancellation(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The real SDK rejects invalid configuration before touching any target.
	_, err = (&workerScanner{executable: executable}).Scan(ctx, dto.PortScanConfig{Enabled: true, PortMode: "invalid"}, []string{"192.0.2.1"}, nil, func(Finding) error {
		t.Error("invalid configuration emitted a finding")
		return nil
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "port_scan.port_mode") || errors.Is(err, context.Canceled) || ctx.Err() != nil {
		t.Fatalf("SDK failure misclassified: error=%v caller=%v", err, ctx.Err())
	}
}

func TestPortScanWorkerCallbackFailuresKeepCallerContext(t *testing.T) {
	t.Setenv("MANSCAN_TEST_DISCOVERY_WORKER", "1")
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"discovery", "finding", "external_cancel"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			failure := errors.New("fixture callback failure")
			_, err := (&workerScanner{executable: executable}).Scan(ctx, dto.PortScanConfig{Enabled: true}, []string{"192.0.2.1"}, nil, func(Finding) error {
				return failure
			}, func(DiscoveryProgress) error {
				if kind == "external_cancel" {
					cancel()
					return failure
				}
				if kind == "discovery" {
					return failure
				}
				return nil
			})
			if !errors.Is(err, failure) || errors.Is(err, context.Canceled) != (kind == "external_cancel") {
				t.Fatalf("kind=%s error=%v", kind, err)
			}
			if kind != "external_cancel" && ctx.Err() != nil {
				t.Fatalf("caller cancelled by cleanup: %v", ctx.Err())
			}
		})
	}
}
