package service

import (
	"context"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/logx"
	"ManScan/server/internal/pkg/monitoring"
	"ManScan/server/internal/repository"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// MonitorOptions injects startup metadata and live integration/process sources.
type MonitorOptions struct {
	StartedAt    time.Time
	Processes    *monitoring.Processes
	Dependencies *monitoring.Dependencies
	Repository   repository.MonitorRepository
	History      repository.MonitorHistoryRepository
	InstanceID   string
	Logger       *logx.Logger
}

// MonitorMetricRunner owns sampling workers until the application context stops.
type MonitorMetricRunner interface{ Run(ctx context.Context) }

type monitorSampler struct {
	options         MonitorOptions
	root            string
	mu              sync.RWMutex
	items           []dto.MonitorMetric
	usage           dto.MonitorMetric
	runOnce         sync.Once
	previousTime    time.Time
	previousCPU     map[string]cpu.TimesStat
	previousNetwork map[string]gnet.IOCountersStat
	previousDisk    map[string]disk.IOCountersStat
	previousProcess map[int32]processSample
	cpuTimes        func(context.Context, bool) ([]cpu.TimesStat, error)
	network         func(context.Context, bool) ([]gnet.IOCountersStat, error)
	diskIO          func(context.Context, ...string) (map[string]disk.IOCountersStat, error)
}

type processSample struct {
	created int64
	seconds float64
	at      time.Time
}

func newMonitorSampler(root string, options MonitorOptions) *monitorSampler {
	if options.StartedAt.IsZero() {
		options.StartedAt = time.Now()
	}
	if options.Dependencies == nil {
		options.Dependencies = monitoring.NewDependencies()
	}
	s := &monitorSampler{root: root, options: options, cpuTimes: cpu.TimesWithContext, network: gnet.IOCountersWithContext, diskIO: disk.IOCountersWithContext}
	s.items = []dto.MonitorMetric{pendingMetric("host_cpu", "CPU", "percent"), pendingMetric("host_network", "网络流量", "bytes/second"), pendingMetric("host_disk_io", "磁盘 I/O", "mixed"), pendingMetric("scan_processes", "扫描子进程", "mixed")}
	s.usage = pendingMetric("scan_data_usage", "扫描数据占用", "bytes")
	return s
}

func pendingMetric(key, name, unit string) dto.MonitorMetric {
	return dto.MonitorMetric{Key: key, Name: name, Unit: unit, Status: "warming_up", Message: "等待首次采样"}
}
func unavailableMetric(key, name, unit string) dto.MonitorMetric {
	item := pendingMetric(key, name, unit)
	item.Status = "unavailable"
	item.Message = "指标采集暂不可用"
	return item
}
func sampledMetric(key, name, unit string, details any, at time.Time) dto.MonitorMetric {
	return dto.MonitorMetric{Key: key, Name: name, Unit: unit, Status: "ok", Details: details, SampledAt: &at}
}

// Run starts independent resource and directory workers; repeated calls do not duplicate workers.
func (s *monitorMetricService) Run(ctx context.Context) {
	if s.sampler == nil {
		return
	}
	s.sampler.runOnce.Do(func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); s.sampler.runUsage(ctx) }()
		go func() { defer wg.Done(); s.runRetention(ctx) }()
		ticker := time.NewTicker(monitorSampleInterval)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				break
			}
			sampleCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			s.sampler.sample(sampleCtx, time.Now())
			s.capture(sampleCtx)
			cancel()
			select {
			case <-ctx.Done():
				wg.Wait()
				return
			case <-ticker.C:
			}
		}
		wg.Wait()
	})
}

func (s *monitorSampler) snapshot() []dto.MonitorMetric {
	s.mu.RLock()
	items := append([]dto.MonitorMetric(nil), s.items...)
	usage := s.usage
	s.mu.RUnlock()
	now := time.Now().UTC()
	state := dto.MonitorServiceState{PID: os.Getpid(), StartedAt: s.options.StartedAt.UTC(), UptimeSeconds: math.Max(0, time.Since(s.options.StartedAt).Seconds()), Version: "unknown", GoVersion: runtime.Version(), OS: runtime.GOOS, Architecture: runtime.GOARCH}
	if build, ok := debug.ReadBuildInfo(); ok {
		if build.Main.Version != "" {
			state.Version = build.Main.Version
		}
		for _, setting := range build.Settings {
			switch setting.Key {
			case "vcs.revision":
				state.Revision = setting.Value
			case "vcs.modified":
				state.Modified = setting.Value == "true"
			}
		}
	}
	items = append(items, usage, sampledMetric("service_runtime", "服务运行状态", "mixed", state, now), sampledMetric("external_dependencies", "外部依赖", "mixed", dto.MonitorDependencies{Items: s.options.Dependencies.Snapshot()}, now))
	return items
}

func rate(current, previous uint64, elapsed float64) *float64 {
	if elapsed <= 0 || current < previous {
		return nil
	}
	value := float64(current-previous) / elapsed
	return &value
}
func latency(currentTime, previousTime, currentCount, previousCount uint64) *float64 {
	if currentCount <= previousCount || currentTime < previousTime {
		return nil
	}
	value := float64(currentTime-previousTime) / float64(currentCount-previousCount)
	return &value
}
func cpuUtilization(current, previous cpu.TimesStat) *float64 {
	values := [][2]float64{{current.User, previous.User}, {current.Nice, previous.Nice}, {current.System, previous.System}, {current.Irq, previous.Irq}, {current.Softirq, previous.Softirq}, {current.Steal, previous.Steal}, {current.Idle, previous.Idle}, {current.Iowait, previous.Iowait}}
	var busy, total float64
	for i, pair := range values {
		delta := pair[0] - pair[1]
		if delta < 0 || math.IsNaN(delta) || math.IsInf(delta, 0) {
			return nil
		}
		total += delta
		if i < 6 {
			busy += delta
		}
	}
	if total <= 0 {
		return nil
	}
	value := math.Round(busy/total*10000) / 100
	return &value
}

func (s *monitorSampler) sample(ctx context.Context, now time.Time) {
	now = now.UTC()
	elapsed := now.Sub(s.previousTime).Seconds()
	if s.previousTime.IsZero() {
		elapsed = 0
	}
	items := []dto.MonitorMetric{}
	cpus, err := s.cpuTimes(ctx, true)
	if err != nil || len(cpus) == 0 {
		items = append(items, unavailableMetric("host_cpu", "CPU", "percent"))
		s.previousCPU = nil
	} else {
		details := dto.MonitorCPU{LogicalCores: len(cpus), Cores: make([]dto.MonitorCPUCore, 0, len(cpus))}
		next := make(map[string]cpu.TimesStat, len(cpus))
		var currentTotal, previousTotal cpu.TimesStat
		allValid := len(s.previousCPU) == len(cpus)
		for _, current := range cpus {
			var percent *float64
			previous, exists := s.previousCPU[current.CPU]
			if exists && elapsed > 0 {
				percent = cpuUtilization(current, previous)
			}
			if percent == nil {
				allValid = false
			}
			details.Cores = append(details.Cores, dto.MonitorCPUCore{Name: current.CPU, UsedPercent: percent})
			next[current.CPU] = current
			currentTotal = addCPUTimes(currentTotal, current)
			previousTotal = addCPUTimes(previousTotal, previous)
		}
		if allValid {
			details.UsedPercent = cpuUtilization(currentTotal, previousTotal)
		}
		item := sampledMetric("host_cpu", "CPU", "percent", details, now)
		if details.UsedPercent == nil {
			item.Status = "warming_up"
			item.Message = "等待有效的连续 CPU 采样"
		}
		items = append(items, item)
		s.previousCPU = next
	}
	network, err := s.network(ctx, true)
	if err != nil {
		items = append(items, unavailableMetric("host_network", "网络流量", "bytes/second"))
		s.previousNetwork = nil
	} else {
		details := make([]dto.MonitorNetwork, 0, len(network))
		next := make(map[string]gnet.IOCountersStat, len(network))
		for _, current := range network {
			row := dto.MonitorNetwork{Name: current.Name, BytesSent: current.BytesSent, BytesReceived: current.BytesRecv, ErrorsIn: current.Errin, ErrorsOut: current.Errout, DropsIn: current.Dropin, DropsOut: current.Dropout}
			if previous, ok := s.previousNetwork[current.Name]; ok {
				row.SendBytesPerSecond = rate(current.BytesSent, previous.BytesSent, elapsed)
				row.ReceiveBytesPerSecond = rate(current.BytesRecv, previous.BytesRecv, elapsed)
			}
			details = append(details, row)
			next[current.Name] = current
		}
		sort.Slice(details, func(i, j int) bool { return details[i].Name < details[j].Name })
		items = append(items, sampledMetric("host_network", "网络流量", "bytes/second", details, now))
		s.previousNetwork = next
	}
	disks, err := s.diskIO(ctx)
	if err != nil || len(disks) == 0 {
		items = append(items, unavailableMetric("host_disk_io", "磁盘 I/O", "mixed"))
		s.previousDisk = nil
	} else {
		details := make([]dto.MonitorDiskIO, 0, len(disks))
		for name, current := range disks {
			row := dto.MonitorDiskIO{Name: name, ReadBytes: current.ReadBytes, WriteBytes: current.WriteBytes}
			if previous, ok := s.previousDisk[name]; ok && elapsed > 0 {
				row.ReadBytesPerSecond = rate(current.ReadBytes, previous.ReadBytes, elapsed)
				row.WriteBytesPerSecond = rate(current.WriteBytes, previous.WriteBytes, elapsed)
				row.ReadIOPS = rate(current.ReadCount, previous.ReadCount, elapsed)
				row.WriteIOPS = rate(current.WriteCount, previous.WriteCount, elapsed)
				// gopsutil reports read/write service time on Linux; other OS values may be unsupported zeros.
				if runtime.GOOS == "linux" {
					row.ReadLatencyMS = latency(current.ReadTime, previous.ReadTime, current.ReadCount, previous.ReadCount)
					row.WriteLatencyMS = latency(current.WriteTime, previous.WriteTime, current.WriteCount, previous.WriteCount)
				}
			}
			details = append(details, row)
		}
		sort.Slice(details, func(i, j int) bool { return details[i].Name < details[j].Name })
		items = append(items, sampledMetric("host_disk_io", "磁盘 I/O", "mixed", details, now))
		s.previousDisk = disks
	}
	items = append(items, s.collectProcesses(ctx, now))
	s.previousTime = now
	s.mu.Lock()
	s.items = items
	s.mu.Unlock()
}

func addCPUTimes(a, b cpu.TimesStat) cpu.TimesStat {
	return cpu.TimesStat{User: a.User + b.User, Nice: a.Nice + b.Nice, System: a.System + b.System, Irq: a.Irq + b.Irq, Softirq: a.Softirq + b.Softirq, Steal: a.Steal + b.Steal, Idle: a.Idle + b.Idle, Iowait: a.Iowait + b.Iowait}
}

// MonitorProcesses exposes the registry to the monitoring service, without extending task APIs.
func (s *scanTaskService) MonitorProcesses() *monitoring.Processes { return s.processes }

func (s *monitorSampler) collectProcesses(ctx context.Context, now time.Time) dto.MonitorMetric {
	if s.options.Processes == nil {
		return unavailableMetric("scan_processes", "扫描子进程", "mixed")
	}
	registrations := s.options.Processes.Snapshot()
	details := dto.MonitorScanProcesses{Count: len(registrations), Items: []dto.MonitorScanProcess{}}
	if len(registrations) > 256 {
		registrations = registrations[:256]
		details.Truncated = true
	}
	next := make(map[int32]processSample)
	for _, registered := range registrations {
		row := dto.MonitorScanProcess{PID: registered.PID, TaskID: registered.TaskID, Phase: registered.Phase, StartedAt: registered.StartedAt.UTC(), RuntimeSeconds: math.Max(0, now.Sub(registered.StartedAt).Seconds()), Status: "unavailable"}
		p, err := process.NewProcessWithContext(ctx, registered.PID)
		if err == nil {
			created, createErr := p.CreateTimeWithContext(ctx)
			parent, parentErr := p.PpidWithContext(ctx)
			// Do not report a recycled PID that now belongs to another process.
			if createErr == nil && parentErr == nil && parent == int32(os.Getpid()) && registered.CreatedMillis > 0 && created == registered.CreatedMillis {
				memory, memoryErr := p.MemoryInfoWithContext(ctx)
				times, timeErr := p.TimesWithContext(ctx)
				if memoryErr == nil && memory != nil {
					rss := memory.RSS
					row.RSSBytes = &rss
					row.Status = "ok"
				}
				if timeErr == nil && times != nil {
					seconds := times.User + times.System
					if previous, ok := s.previousProcess[registered.PID]; ok && previous.created == created && now.After(previous.at) && seconds >= previous.seconds {
						value := (seconds - previous.seconds) / now.Sub(previous.at).Seconds() * 100
						row.CPUPercent = &value
					}
					next[registered.PID] = processSample{created: created, seconds: seconds, at: now}
				}
			}
		}
		details.Items = append(details.Items, row)
	}
	s.previousProcess = next
	return sampledMetric("scan_processes", "扫描子进程", "mixed", details, now)
}
