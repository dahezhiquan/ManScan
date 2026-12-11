package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/monitoring"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	gnet "github.com/shirou/gopsutil/v4/net"
)

func monitorItem(t *testing.T, items []dto.MonitorMetric, key string) dto.MonitorMetric {
	t.Helper()
	for _, item := range items {
		if item.Key == key {
			return item
		}
	}
	t.Fatalf("missing %s", key)
	return dto.MonitorMetric{}
}
func monitorSamplerFixture() (*monitorSampler, *uint64) {
	s := newMonitorSampler("/example/data", MonitorOptions{Processes: monitoring.NewProcesses()})
	counter := uint64(100)
	s.cpuTimes = func(context.Context, bool) ([]cpu.TimesStat, error) {
		return []cpu.TimesStat{{CPU: "cpu0", User: float64(counter), Idle: float64(counter) * 3}, {CPU: "cpu1", User: float64(counter) * 2, Idle: float64(counter) * 2}}, nil
	}
	s.network = func(context.Context, bool) ([]gnet.IOCountersStat, error) {
		return []gnet.IOCountersStat{{Name: "test0", BytesSent: counter * 10, BytesRecv: counter * 20}}, nil
	}
	s.diskIO = func(context.Context, ...string) (map[string]disk.IOCountersStat, error) {
		return map[string]disk.IOCountersStat{"testdisk": {ReadBytes: counter * 100, WriteBytes: counter * 200, ReadCount: counter, WriteCount: counter * 2, ReadTime: counter * 2, WriteTime: counter * 4}}, nil
	}
	return s, &counter
}

func TestMonitorSamplerRatesWarmupAndCounterReset(t *testing.T) {
	s, counter := monitorSamplerFixture()
	now := time.Now()
	s.sample(context.Background(), now)
	initial := s.snapshot()
	if row := monitorItem(t, initial, "host_cpu"); row.Status != "warming_up" || row.Details.(dto.MonitorCPU).UsedPercent != nil {
		t.Fatal("CPU warmup is not null")
	}
	if monitorItem(t, initial, "host_network").Details.([]dto.MonitorNetwork)[0].SendBytesPerSecond != nil {
		t.Fatal("rate fabricated on first sample")
	}
	*counter = 110
	s.sample(context.Background(), now.Add(5*time.Second))
	items := s.snapshot()
	cpus := monitorItem(t, items, "host_cpu").Details.(dto.MonitorCPU)
	if cpus.UsedPercent == nil || *cpus.UsedPercent != 37.5 || *cpus.Cores[0].UsedPercent != 25 || *cpus.Cores[1].UsedPercent != 50 {
		t.Fatalf("CPU=%+v", cpus)
	}
	network := monitorItem(t, items, "host_network").Details.([]dto.MonitorNetwork)[0]
	if *network.SendBytesPerSecond != 20 || *network.ReceiveBytesPerSecond != 40 {
		t.Fatalf("network=%+v", network)
	}
	device := monitorItem(t, items, "host_disk_io").Details.([]dto.MonitorDiskIO)[0]
	if *device.ReadIOPS != 2 || *device.WriteIOPS != 4 || *device.ReadBytesPerSecond != 200 || *device.WriteBytesPerSecond != 400 {
		t.Fatalf("disk=%+v", device)
	}
	*counter = 1
	s.sample(context.Background(), now.Add(10*time.Second))
	items = s.snapshot()
	if monitorItem(t, items, "host_network").Details.([]dto.MonitorNetwork)[0].SendBytesPerSecond != nil || monitorItem(t, items, "host_disk_io").Details.([]dto.MonitorDiskIO)[0].ReadIOPS != nil {
		t.Fatal("counter reset produced a rate")
	}
	if monitorItem(t, items, "host_cpu").Details.(dto.MonitorCPU).UsedPercent != nil {
		t.Fatal("CPU counter reset accepted")
	}
}

func TestMonitorSamplerFailureAndRecovery(t *testing.T) {
	s, _ := monitorSamplerFixture()
	now := time.Now()
	s.sample(context.Background(), now)
	collector := s.network
	s.network = func(context.Context, bool) ([]gnet.IOCountersStat, error) {
		return nil, errors.New("private network detail")
	}
	s.sample(context.Background(), now.Add(5*time.Second))
	if monitorItem(t, s.snapshot(), "host_network").Status != "unavailable" {
		t.Fatal("missing failure status")
	}
	s.network = collector
	s.sample(context.Background(), now.Add(10*time.Second))
	if monitorItem(t, s.snapshot(), "host_network").Details.([]dto.MonitorNetwork)[0].SendBytesPerSecond != nil {
		t.Fatal("rate used stale baseline")
	}
}

type monitorUsageRepo struct{ fail bool }

func (r monitorUsageRepo) ScreenshotUsage(context.Context) (uint64, uint64, error) {
	if r.fail {
		return 0, 0, errors.New("private database detail")
	}
	return 150, 2, nil
}
func TestMonitorDataUsageCategoriesAndSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	for name, content := range map[string]string{
		"runtime/1/events.jsonl": "logs", "runtime/1/debug.log": "excluded", "runtime/1/archive.zip": "excluded",
		"runtime/1/progress.json": "state", "responses/1.zip": "response",
		"project/item": "cache", "project/nested/data.zip": "model",
		"cache/item": "excluded", "tmp/item": "tmp", "attack-path-cache/decisions.sqlite": "excluded",
		"other": "other", "unrelated/nested/item": "excluded",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("do not count"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "project", "linked-directory")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "project", "linked-file")); err != nil {
		t.Fatal(err)
	}
	s := newMonitorSampler(root, MonitorOptions{Repository: monitorUsageRepo{}})
	item := s.collectUsage(context.Background())
	if item.Status != "ok" {
		t.Fatalf("status=%s", item.Status)
	}
	want := map[string]uint64{"runtime": 5, "responses": 8, "cache": 10, "screenshots": 150}
	wantFiles := map[string]uint64{"runtime": 1, "responses": 1, "cache": 2, "screenshots": 2}
	if len(item.Details.([]dto.MonitorDataUsage)) != len(want) {
		t.Fatalf("unexpected categories: %+v", item.Details)
	}
	for _, row := range item.Details.([]dto.MonitorDataUsage) {
		expected, exists := want[row.Key]
		if !exists || row.Bytes != expected || row.Files != wantFiles[row.Key] || row.Status != "ok" {
			t.Fatalf("usage=%+v", row)
		}
	}
	s.options.Repository = monitorUsageRepo{fail: true}
	item = s.collectUsage(context.Background())
	if item.Status != "partial" {
		t.Fatal("database failure hidden")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s.collectUsage(ctx).Status != "partial" {
		t.Fatal("canceled directory scan reported success")
	}
}

func TestMonitorProcessHelper(t *testing.T) {
	if os.Getenv("MANSCAN_MONITOR_PROCESS_HELPER") != "1" {
		return
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}
func TestMonitorRegisteredChildResources(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestMonitorProcessHelper$")
	cmd.Env = append(os.Environ(), "MANSCAN_MONITOR_PROCESS_HELPER=1")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := input.Close(); err != nil {
			t.Error(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	registry := monitoring.NewProcesses()
	stop := monitoring.Track(monitoring.WithTask(context.Background(), registry, 99), cmd.Process.Pid, "scan")
	defer stop()
	s := newMonitorSampler(t.TempDir(), MonitorOptions{Processes: registry})
	now := time.Now()
	item := s.collectProcesses(context.Background(), now)
	rows := item.Details.(dto.MonitorScanProcesses)
	if rows.Count != 1 || rows.Items[0].TaskID != 99 || rows.Items[0].Status != "ok" || rows.Items[0].RSSBytes == nil {
		t.Fatalf("processes=%+v", rows)
	}
	item = s.collectProcesses(context.Background(), now.Add(time.Second))
	rows = item.Details.(dto.MonitorScanProcesses)
	if rows.Items[0].CPUPercent == nil {
		t.Fatal("missing process CPU interval")
	}
	stop()
	item = s.collectProcesses(context.Background(), now.Add(2*time.Second))
	if item.Details.(dto.MonitorScanProcesses).Count != 0 {
		t.Fatal("finished process retained")
	}
}

func TestMonitorSamplingLifecycle(t *testing.T) {
	s, _ := monitorSamplerFixture()
	s.root = t.TempDir()
	s.options.Repository = monitorUsageRepo{}
	svc := NewMonitorMetricService(s.root).(*monitorMetricService)
	svc.sampler = s
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { svc.Run(ctx); close(done) }()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for {
		if monitorItem(t, s.snapshot(), "scan_data_usage").Status == "ok" {
			break
		}
		select {
		case <-deadline.C:
			cancel()
			t.Fatal("sampling did not start")
		case <-ticker.C:
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("sampler did not stop")
	}
}

func TestMonitorSOCDependencyIntegration(t *testing.T) {
	_, keys, _ := newSOCServiceTest(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "session=fictional" {
			t.Error("missing Cookie")
		}
		w.Header().Set("Content-Type", "application/json")
		var body string
		if r.URL.Path == "/"+socUserInfoPath {
			body = `{"code":200,"result":[{"username":"fictional_owner","organizationName":"示例部门"}]}`
		} else {
			body = `{"status":0,"data":12}`
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}))
	defer upstream.Close()
	deps := monitoring.NewDependencies()
	svc := NewSOCVulnerabilityService(keys, NewAPIKeyRateLimiter(keys), deps).(*socVulnerabilityService)
	svc.platformURL = upstream.URL + "/"
	addSOCKey(t, keys, svc.platformURL, "session=fictional")
	if _, err := svc.Create(context.Background(), dto.CreateSOCVulnerabilityRequest{Receiver: "fictional_owner"}); err != nil {
		t.Fatal(err)
	}
	for _, item := range deps.Snapshot() {
		if item.Name == "soc" && (item.Requests != 2 || item.Failures != 0 || item.LastSuccessAt == nil) {
			t.Fatalf("stats=%+v", item)
		}
	}
}

func TestMonitorSamplerRealHost(t *testing.T) {
	s := newMonitorSampler(t.TempDir(), MonitorOptions{Processes: monitoring.NewProcesses()})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s.sample(ctx, time.Now())
	// Disk I/O can legitimately be unavailable on some OS/permissions; CPU and network should expose counters.
	if monitorItem(t, s.snapshot(), "host_cpu").Status == "unavailable" {
		t.Fatal("host CPU collection failed")
	}
	if monitorItem(t, s.snapshot(), "host_network").Status != "ok" {
		t.Fatal("host network collection failed")
	}
}
