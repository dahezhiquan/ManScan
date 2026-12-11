package service

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"

	"ManScan/server/internal/model/dto"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

// MonitorMetricService 提供服务运行环境的实时容量指标。
type MonitorMetricService interface {
	List(ctx context.Context) (*dto.MonitorMetricsResponse, error)
	History(ctx context.Context, query dto.MonitorHistoryQuery) (*dto.MonitorHistoryResponse, error)
}

type monitorMetricService struct {
	latestMu    sync.RWMutex
	latest      *dto.MonitorMetricsResponse
	sampler     *monitorSampler
	storagePath string
	memory      func(context.Context) (*mem.VirtualMemoryStat, error)
	storage     func(context.Context, string) (*disk.UsageStat, error)
}

// NewMonitorMetricService 使用服务端配置的数据根目录定位存储文件系统。
func NewMonitorMetricService(storagePath string, options ...MonitorOptions) MonitorMetricService {
	var selected MonitorOptions
	if len(options) > 0 {
		selected = options[0]
	}
	return &monitorMetricService{storagePath: storagePath, memory: mem.VirtualMemoryWithContext, storage: disk.UsageWithContext, sampler: newMonitorSampler(storagePath, selected)}
}

// List 返回最新采样；启动首轮完成之前按需组装一次，不写入历史。
func (s *monitorMetricService) List(ctx context.Context) (*dto.MonitorMetricsResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.latestMu.RLock()
	latest := s.latest
	s.latestMu.RUnlock()
	if latest != nil {
		return latest, nil
	}
	return s.collect(ctx)
}

func (s *monitorMetricService) collect(ctx context.Context) (*dto.MonitorMetricsResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	items := []dto.MonitorMetric{
		{Key: "host_memory", Name: "主机内存", Unit: "bytes", Status: "unavailable", Message: "内存指标暂不可用"},
		{Key: "host_storage", Name: "主机存储", Unit: "bytes", Status: "unavailable", Message: "数据目录所在磁盘指标暂不可用"},
	}
	memory, memoryErr := s.memory(ctx)
	if memoryErr == nil && memory != nil && memory.Available <= memory.Total {
		// Available 包含可回收缓存，避免将缓存全部计算为内存压力。
		setMonitorCapacity(&items[0], memory.Total, memory.Total-memory.Available, memory.Available)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.storagePath != "" {
		storage, storageErr := s.storage(ctx, s.storagePath)
		if storageErr == nil && storage != nil {
			setMonitorCapacity(&items[1], storage.Total, storage.Used, storage.Free)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.sampler != nil {
		items = append(items, s.sampler.snapshot()...)
	}
	available := false
	for _, item := range items {
		if item.Status == "ok" || item.Status == "partial" {
			available = true
			break
		}
	}
	if !available {
		return nil, errors.New("监控指标暂不可用")
	}
	return &dto.MonitorMetricsResponse{CollectedAt: time.Now().UTC(), Items: items}, nil
}

func setMonitorCapacity(item *dto.MonitorMetric, total, used, available uint64) {
	if total == 0 || used > total || available > total || used > total-available {
		return
	}
	percent := math.Round(float64(used)/float64(total)*10000) / 100
	item.Status, item.Message = "ok", ""
	item.Total, item.Used, item.Available, item.UsedPercent = &total, &used, &available, &percent
}
