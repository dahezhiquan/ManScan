package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/portscan"
	"ManScan/server/internal/pkg/scanruntime"
	"ManScan/server/internal/repository"
)

type portScannerStub struct {
	progress []portscan.DiscoveryProgress
	run      func(context.Context, dto.PortScanConfig, []string, []string, func(portscan.Finding) error) (portscan.Report, error)
}

func (s portScannerStub) Scan(ctx context.Context, c dto.PortScanConfig, targets, excluded []string, emit func(portscan.Finding) error, progress func(portscan.DiscoveryProgress) error) (portscan.Report, error) {
	for _, p := range s.progress {
		if progress != nil {
			if err := progress(p); err != nil {
				return portscan.Report{}, err
			}
		}
	}
	return s.run(ctx, c, targets, excluded, emit)
}

func TestPortScanStageReplacesIPsWithoutAssetWritesAndCaches(t *testing.T) {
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
		want := []string{"example.test", "https://192.0.2.2", "192.0.2.1:8443", "udp://192.0.2.1:53"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("targets=%v", got)
		}
	}
	if calls != 1 || len(ports.observationValues) != 0 || len(hosts.observationValues) != 0 {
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

func TestPortScanReplacesEmptyAndIPv6Results(t *testing.T) {
	original := []string{"192.0.2.1", "2001:db8::1", "192.0.2.2", "example.test", "192.0.2.1:443"}
	discovered := []string{"192.0.2.1:443", "udp://192.0.2.1:443", "[2001:db8::1]:53", "udp://[2001:db8::1]:53", "192.0.2.2:22", "udp://192.0.2.2:22", "192.0.2.99:80", "192.0.2.1:0"}
	got := replacePortScanTargets(original, discovered, []string{"192.0.2.2:22"})
	want := []string{"example.test", "192.0.2.1:443", "udp://192.0.2.1:443", "[2001:db8::1]:53", "udp://[2001:db8::1]:53"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if got := replacePortScanTargets(original, nil, nil); !reflect.DeepEqual(got, []string{"example.test", "192.0.2.1:443"}) {
		t.Fatal(got)
	}
}

func TestPortScanNoFindingsWithoutRepositories(t *testing.T) {
	for _, passive := range []bool{false, true} {
		state, err := scanruntime.NewState(903, "ports", "ports", 1, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		svc := &scanTaskService{portScanner: portScannerStub{run: func(context.Context, dto.PortScanConfig, []string, []string, func(portscan.Finding) error) (portscan.Report, error) {
			return portscan.Report{}, nil
		}}}
		got, err := svc.scanPortsBeforeTask(context.Background(), dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true, Passive: passive}}, []string{"192.0.2.1"}, newScanTaskRuntime(state))
		if err != nil || len(got) != 0 {
			t.Fatalf("got %v err %v", got, err)
		}
	}
}

func TestPortScanLegacyCacheRescansUDP(t *testing.T) {
	state, err := scanruntime.NewState(904, "ports", "ports", 1, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(filepath.Dir(state.LogFilePath), "port-scan-completed.json")
	resumePath := filepath.Join(filepath.Dir(state.LogFilePath), "resume.cfg")
	if err := os.WriteFile(resumePath, []byte("old indices"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{\"version\":1,\"targets\":[]}"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	svc := &scanTaskService{portScanner: portScannerStub{run: func(_ context.Context, _ dto.PortScanConfig, _, _ []string, emit func(portscan.Finding) error) (portscan.Report, error) {
		calls++
		return portscan.Report{}, emit(portscan.Finding{IP: "192.0.2.1", Port: 53, Protocol: "udp"})
	}}}
	got, err := svc.scanPortsBeforeTask(context.Background(), dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true, ScanMode: "udp"}}, []string{"192.0.2.1"}, newScanTaskRuntime(state))
	if _, err := os.Stat(resumePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old resume retained: %v", err)
	}
	if err != nil || calls != 1 || !reflect.DeepEqual(got, []string{"udp://192.0.2.1:53"}) {
		t.Fatalf("got=%v calls=%d err=%v", got, calls, err)
	}
}

func TestPortScanUDPPreflightAndLaterAssetWrite(t *testing.T) {
	target := "udp://192.0.2.1:53"
	result, err := probeAssetDomainTarget(context.Background(), nil, nil, nil, target, nil, nil, nil, nil, false)
	if err != nil || len(result.CheckedDomains) != 0 || len(result.Observations) != 0 || len(result.UnresponsiveFingerprintTargets) != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if len(assetDomainProbeURLs(target)) != 0 {
		t.Fatal("UDP scheduled for HTTP probing")
	}
	hosts, ports := &assetHostRepositoryStub{}, &assetHostPortRepositoryStub{}
	svc := &scanTaskService{assetHostRepository: hosts, assetHostPortRepository: ports}
	observations := []repository.AssetDomainServiceAssetObservation{{Domain: "192.0.2.1:53", AppName: "dns", PortProtocol: "udp", NonHTTPService: true}}
	if err := svc.syncAssetServiceAssets(context.Background(), observations, nil, nil, []repository.AssetDomainObservation{{Domain: "192.0.2.1:53"}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if len(ports.observationValues) != 1 || len(hosts.observationValues) != 1 {
		t.Fatal("main-scan observation not persisted")
	}
	if got := ports.observationValues[0][0]; got.PortProtocol != "udp" || got.PortNumber != 53 || got.ServiceName != "dns" {
		t.Fatalf("wrong protocol/endpoint: %+v", got)
	}
}

func TestPortScanNoFindingsSkipsMainProcess(t *testing.T) {
	state, err := scanruntime.NewState(905, "ports", "ports", 1, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := &scanTaskService{portScanner: portScannerStub{run: func(context.Context, dto.PortScanConfig, []string, []string, func(portscan.Finding) error) (portscan.Report, error) {
		return portscan.Report{}, nil
	}}}
	plan := &normalizedTaskRequest{Raw: dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true}}, CollectedTargets: []string{"192.0.2.1"}}
	if err := svc.executeTaskPlan(plan, newScanTaskRuntime(state)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(state.LogFilePath), "targets.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("main targets unexpectedly created: %v", err)
	}
}

func TestPortScanPassiveFindingsDoNotWriteAssets(t *testing.T) {
	state, err := scanruntime.NewState(906, "ports", "ports", 1, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	svc := &scanTaskService{portScanner: portScannerStub{run: func(_ context.Context, _ dto.PortScanConfig, _, _ []string, emit func(portscan.Finding) error) (portscan.Report, error) {
		return portscan.Report{}, emit(portscan.Finding{IP: "192.0.2.1", Port: 443, Protocol: "tcp", Passive: true})
	}}}
	got, err := svc.scanPortsBeforeTask(context.Background(), dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true, Passive: true}}, []string{"192.0.2.1"}, newScanTaskRuntime(state))
	if err != nil || !reflect.DeepEqual(got, []string{"192.0.2.1:443"}) {
		t.Fatalf("got=%v err=%v", got, err)
	}
}

func TestPortScanUDPCompletionDoesNotInvalidateTCP(t *testing.T) {
	ports := &assetHostPortRepositoryStub{}
	queue := newAssetDomainServiceAssetQueue(&scanTaskService{assetHostPortRepository: ports})
	queue.Enqueue(assetDomainServiceAssetResultEvent{completedTarget: "udp://192.0.2.1:53"})
	queue.CloseAndWait()
	if len(ports.staleTargets) != 0 {
		t.Fatalf("unexpected cross-protocol stale update: %v", ports.staleTargets)
	}
}

func TestPortScanDiscoveryLogsReachFrontend(t *testing.T) {
	for _, alive := range []int{0, 1} {
		state, err := scanruntime.NewState(910, "discovery", "fixture", 2, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer state.Close()
		subscriber, unsubscribe := state.Subscribe()
		defer unsubscribe()
		svc := &scanTaskService{portScanner: portScannerStub{
			progress: []portscan.DiscoveryProgress{{Targets: 2}, {Completed: true, Targets: 2, Alive: alive, Excluded: 2 - alive}},
			run: func(context.Context, dto.PortScanConfig, []string, []string, func(portscan.Finding) error) (portscan.Report, error) {
				return portscan.Report{}, nil
			},
		}}
		runtime := newScanTaskRuntime(state)
		request := dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true, HostDiscovery: true}}
		inputs := []string{"192.0.2.1", "192.0.2.2"}
		if _, err := svc.scanPortsBeforeTask(context.Background(), request, inputs, runtime); err != nil {
			t.Fatal(err)
		}
		check := func(events []scanruntime.TaskLogEvent) {
			t.Helper()
			if len(events) != 4 || events[0].Type != "port_scan_started" || events[1].Type != "port_scan_host_discovery_started" || events[2].Type != "port_scan_host_discovery_completed" || events[3].Type != "port_scan_completed" {
				t.Fatalf("unexpected events: %+v", events)
			}
			want := fmt.Sprintf("主机发现完成：本次发现 %d 个主机，无响应排除 %d 个", alive, 2-alive)
			if events[1].Message != "主机发现开始：共 2 个 IP" || events[2].Message != want {
				t.Fatalf("unexpected discovery logs: %+v", events[1:3])
			}
		}
		check(scanruntime.FilterFrontendLogEvents(state.EventsSince(0, 100).Events))
		check(state.FrontendEventsBefore(0, 100).Events)
		stored, _, _, err := scanruntime.ReadFrontendLogEventsBeforeFromFile(state.LogFilePath, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		check(stored)
		var streamed []scanruntime.TaskLogEvent
		for i := 0; i < 4; i++ {
			select {
			case event := <-subscriber:
				streamed = append(streamed, event)
			case <-time.After(time.Second):
				t.Fatal("missing discovery event on live stream")
			}
		}
		check(scanruntime.FilterFrontendLogEvents(streamed))
		if _, err := svc.scanPortsBeforeTask(context.Background(), request, inputs, runtime); err != nil {
			t.Fatal(err)
		}
		if events := state.EventsSince(0, 100).Events; len(events) != 5 || events[4].Type != "port_scan_cache_reused" {
			t.Fatalf("cached stage repeated discovery logs: %+v", events)
		}
	}
}
