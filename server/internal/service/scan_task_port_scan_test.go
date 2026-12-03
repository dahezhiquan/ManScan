package service

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/portscan"
	"ManScan/server/internal/pkg/scanruntime"
)

type portScannerStub struct {
	run func(context.Context, dto.PortScanConfig, []string, []string, func(portscan.Finding) error) (portscan.Report, error)
}

func (s portScannerStub) Scan(ctx context.Context, c dto.PortScanConfig, targets, excluded []string, emit func(portscan.Finding) error) (portscan.Report, error) {
	return s.run(ctx, c, targets, excluded, emit)
}

func TestPortScanStagePreservesTargetsAndCaches(t *testing.T) {
	state, err := scanruntime.NewState(901, "ports", "ports", 3, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runtime := newScanTaskRuntime(state)
	hosts := &assetHostRepositoryStub{}
	ports := &assetHostPortRepositoryStub{}
	calls := 0
	svc := &scanTaskService{assetHostRepository: hosts, assetHostPortRepository: ports, portScanner: portScannerStub{run: func(ctx context.Context, c dto.PortScanConfig, targets, excluded []string, emit func(portscan.Finding) error) (portscan.Report, error) {
		calls++
		if !reflect.DeepEqual(targets, []string{"192.0.2.1"}) {
			t.Fatalf("targets=%v", targets)
		}
		for _, f := range []portscan.Finding{{IP: "192.0.2.1", Port: 8443, Protocol: "tcp"}, {IP: "192.0.2.1", Port: 53, Protocol: "udp"}, {IP: "192.0.2.1", Port: 22, Protocol: "tcp"}} {
			if err := emit(f); err != nil {
				return portscan.Report{}, err
			}
		}
		return portscan.Report{}, nil
	}}}
	request := dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true}, ExcludeTargets: []string{"192.0.2.1:22"}}
	inputs := []string{"192.0.2.1", "example.test", "https://192.0.2.2"}
	for i := 0; i < 2; i++ {
		got, err := svc.scanPortsBeforeTask(context.Background(), request, inputs, runtime)
		if err != nil {
			t.Fatal(err)
		}
		want := append(append([]string{}, inputs...), "192.0.2.1:8443")
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("targets=%v", got)
		}
	}
	if calls != 1 || len(ports.observationValues) != 1 || len(ports.observationValues[0]) != 2 {
		t.Fatalf("calls=%d observations=%v", calls, ports.observationValues)
	}
}

func TestPortScanDisabledAndPause(t *testing.T) {
	state, err := scanruntime.NewState(902, "ports", "ports", 1, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	runtime := newScanTaskRuntime(state)
	entered := make(chan struct{})
	svc := &scanTaskService{assetHostRepository: &assetHostRepositoryStub{}, assetHostPortRepository: &assetHostPortRepositoryStub{}, portScanner: portScannerStub{run: func(ctx context.Context, _ dto.PortScanConfig, _, _ []string, _ func(portscan.Finding) error) (portscan.Report, error) {
		close(entered)
		<-ctx.Done()
		return portscan.Report{}, ctx.Err()
	}}}
	if _, err := svc.scanPortsBeforeTask(context.Background(), dto.CreateScanTaskRequest{}, []string{"192.0.2.1"}, runtime); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.scanPortsBeforeTask(context.Background(), dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true}}, []string{"192.0.2.1"}, runtime)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("scan did not start")
	}
	runtime.RequestPause()
	select {
	case err := <-done:
		if !errors.Is(err, errScanTaskPausedBeforeProcess) {
			t.Fatalf("pause error=%v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("pause did not cancel scanner")
	}
}

func TestPortScanConfigurationRoundTrip(t *testing.T) {
	plan, err := normalizeCreateTaskRequest(dto.CreateScanTaskRequest{Targets: []string{"192.0.2.0/30", "example.test"}, PortScan: &dto.PortScanConfig{Enabled: true, TimingTemplate: new(0), Rate: new(25)}})
	if err != nil {
		t.Fatal(err)
	}
	record, err := portScanEntity(plan.Raw.PortScan)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := normalizedTaskRequestFromTask(&entity.ScanTask{Targets: mustJSON(plan.CollectedTargets), PortScan: record})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.Raw.PortScan, plan.Raw.PortScan) {
		t.Fatalf("configuration changed: %+v", restored.Raw.PortScan)
	}
	if _, err := normalizeCreateTaskRequest(dto.CreateScanTaskRequest{Targets: []string{"2001:db8::/64"}, PortScan: &dto.PortScanConfig{Enabled: true}}); err == nil {
		t.Fatal("unbounded CIDR accepted")
	}
	if err := validatePortScanTargetSize([]string{"192.0.0.0/16"}, "192.0.0.0/16"); err != nil {
		t.Fatalf("duplicate persisted/inline network: %v", err)
	}
}
