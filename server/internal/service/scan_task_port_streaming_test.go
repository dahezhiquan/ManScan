package service

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/portscan"
	"ManScan/server/internal/pkg/scanruntime"
)

func TestPortScanLiveLogsAndVerifiedTargets(t *testing.T) {
	state, err := scanruntime.NewState(1, "stream", "fixture", 1, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	subscriber, unsubscribe := state.Subscribe()
	defer unsubscribe()
	liveEvents := []scanruntime.TaskLogEvent{}
	svc := &scanTaskService{portScanner: portScannerStub{run: func(ctx context.Context, _ dto.PortScanConfig, _, _ []string, emit func(portscan.Finding) error) (portscan.Report, error) {
		for _, f := range []portscan.Finding{
			{IP: "192.0.2.1", Port: 443, Protocol: "tcp", PendingVerification: true},
			{IP: "192.0.2.1", Port: 443, Protocol: "tcp", PendingVerification: true},
			{IP: "192.0.2.1", Port: 8443, Protocol: "tcp", PendingVerification: true},
			{IP: "192.0.2.1", Port: 22, Protocol: "tcp", PendingVerification: true},
		} {
			if err := emit(f); err != nil {
				return portscan.Report{}, err
			}
		}
		// Consume the subscriber while the scanner is still executing. Neither
		// stage completion nor a progress tick may be needed to publish findings.
		for len(subscriber) > 0 {
			liveEvents = append(liveEvents, <-subscriber)
		}
		if len(liveEvents) != 3 || liveEvents[0].Type != "port_scan_started" {
			t.Fatalf("discoveries were not streamed: %+v", liveEvents)
		}
		for _, event := range liveEvents[1:] {
			if event.Type != "port_scan_result" || !strings.Contains(event.Message, "待复验") {
				t.Fatalf("unexpected live event: %+v", event)
			}
		}
		for range 2 {
			if err := emit(portscan.Finding{IP: "192.0.2.1", Port: 443, Protocol: "tcp"}); err != nil {
				return portscan.Report{}, err
			}
		}
		return portscan.Report{}, nil
	}}}
	request := dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true, Verify: true}, ExcludeTargets: []string{"192.0.2.1:22"}}
	targets, err := svc.scanPortsBeforeTask(context.Background(), request, []string{"192.0.2.1"}, newScanTaskRuntime(state))
	if err != nil || !reflect.DeepEqual(targets, []string{"192.0.2.1:443"}) {
		t.Fatalf("unverified candidate entered downstream scan: targets=%v err=%v", targets, err)
	}
	events := scanruntime.FilterFrontendLogEvents(state.EventsSince(0, 100).Events)
	var types []string
	for _, event := range events {
		types = append(types, event.Type)
	}
	want := []string{"port_scan_started", "port_scan_result", "port_scan_result", "port_scan_verified", "port_scan_verification_failed", "port_scan_completed"}
	if !reflect.DeepEqual(types, want) || events[4].Message != "端口未通过复验：192.0.2.1:8443/tcp，未加入后续扫描" || events[5].Message != "端口扫描阶段结束：共发现 1 个 TCP 端口，0 个 UDP 端口" {
		t.Fatalf("unexpected final events: %+v", events)
	}
	// Reusing the completed checkpoint must retain only verified targets.
	targets, err = svc.scanPortsBeforeTask(context.Background(), request, []string{"192.0.2.1"}, newScanTaskRuntime(state))
	if err != nil || !reflect.DeepEqual(targets, []string{"192.0.2.1:443"}) {
		t.Fatalf("invalid checkpoint targets=%v err=%v", targets, err)
	}
}

func TestPortScanCanceledLiveCandidateIsNotReportedAsVerificationFailure(t *testing.T) {
	state, err := scanruntime.NewState(1, "stream", "fixture", 1, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer state.Close()
	svc := &scanTaskService{portScanner: portScannerStub{run: func(_ context.Context, _ dto.PortScanConfig, _, _ []string, emit func(portscan.Finding) error) (portscan.Report, error) {
		if err := emit(portscan.Finding{IP: "192.0.2.1", Port: 443, Protocol: "tcp", PendingVerification: true}); err != nil {
			return portscan.Report{}, err
		}
		return portscan.Report{}, context.Canceled
	}}}
	_, err = svc.scanPortsBeforeTask(context.Background(), dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true, Verify: true}}, []string{"192.0.2.1"}, newScanTaskRuntime(state))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected error: %v", err)
	}
	events := state.EventsSince(0, 100).Events
	if len(events) != 2 || events[1].Type != "port_scan_result" {
		t.Fatalf("cancellation produced a final verification result: %+v", events)
	}
}
