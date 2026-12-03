package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ManScan/pkg/input/provider/list"
	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/portscan"
	"ManScan/server/internal/repository"
)

func portScanEntity(c *dto.PortScanConfig) (*entity.ScanTaskPortScan, error) {
	if c == nil {
		return nil, nil
	}
	data, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return &entity.ScanTaskPortScan{Enabled: c.Enabled, ConfigJSON: string(data)}, nil
}

func portScanDTO(record *entity.ScanTaskPortScan) (*dto.PortScanConfig, error) {
	if record == nil {
		return nil, nil
	}
	var c dto.PortScanConfig
	if err := json.Unmarshal([]byte(record.ConfigJSON), &c); err != nil {
		return nil, fmt.Errorf("端口扫描配置损坏: %w", err)
	}
	c.Enabled = record.Enabled
	return &c, nil
}

// validatePortScanTargetSize bounds CIDR expansion before collectTargets allocates it.
func validatePortScanTargetSize(targets []string, inline string) error {
	seen := make(map[string]struct{})
	add := func(value string) error {
		seen[value] = struct{}{}
		if len(seen) > 65536 {
			return fmt.Errorf("开启端口扫描时单任务最多支持 65536 个目标")
		}
		return nil
	}
	for _, raw := range append(append([]string{}, targets...), strings.Split(inline, "\n")...) {
		value := normalizeTarget(raw)
		if value == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			bits := prefix.Addr().BitLen() - prefix.Bits()
			if bits > 16 {
				return fmt.Errorf("开启端口扫描时单任务最多支持 65536 个目标，请拆分大网段")
			}
			prefix = prefix.Masked()
			for ip := prefix.Addr(); prefix.Contains(ip); ip = ip.Next() {
				if err := add(ip.String()); err != nil {
					return err
				}
			}
		} else {
			ips, err := expandIPv4LastOctetRange(value)
			if err != nil {
				return err
			}
			if ips != nil {
				for _, ip := range ips {
					if err := add(ip); err != nil {
						return err
					}
				}
			} else if err := add(value); err != nil {
				return err
			}
		}
	}
	return nil
}

type portScanCheckpoint struct {
	Version int      `json:"version"`
	Targets []string `json:"targets"`
	Partial bool     `json:"partial"`
}

func (s *scanTaskService) scanPortsBeforeTask(ctx context.Context, request dto.CreateScanTaskRequest, targets []string, runtime *scanTaskRuntime) ([]string, error) {
	if request.PortScan == nil || !request.PortScan.Enabled {
		return targets, nil
	}
	state := runtime.state
	path := filepath.Join(filepath.Dir(state.LogFilePath), "port-scan-completed.json")
	if data, err := os.ReadFile(path); err == nil {
		var cached portScanCheckpoint
		if err := json.Unmarshal(data, &cached); err != nil || cached.Version != 1 {
			return nil, fmt.Errorf("端口扫描恢复文件无效")
		}
		state.Append("info", "port_scan_cache_reused", "已复用本任务完成的端口扫描阶段")
		return appendUniquePortTargets(targets, cached.Targets, request.ExcludeTargets), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ips := portscan.IPs(targets, request.ExcludeTargets)
	if len(ips) == 0 {
		state.Append("info", "port_scan_skipped", "输入中没有允许扫描的裸 IP 或网段 IP，已跳过端口扫描；域名及 URL 保留原扫描流程")
		return targets, nil
	}
	if s.portScanner == nil {
		return nil, fmt.Errorf("端口扫描执行器未初始化")
	}
	if s.assetHostPortRepository == nil || s.assetHostRepository == nil {
		return nil, fmt.Errorf("端口扫描资产仓储未初始化")
	}
	stageCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !runtime.AttachInterrupt(cancel) {
		return nil, context.Canceled
	}
	defer runtime.ClearInterrupt()
	state.Append("info", "port_scan_started", fmt.Sprintf("端口扫描开始：%d 个 IP，模式 %s，端口选择 %s", len(ips), request.PortScan.ScanMode, request.PortScan.PortMode))
	if request.PortScan.Passive {
		state.Append("info", "port_scan_passive", "查询 Shodan InternetDB 历史端口；不更新资产实时存活状态，TCP 候选仍进入后续主动扫描")
	}
	var regions []assetDomainNetworkRegion
	if s.assetDomainRepository != nil {
		items, err := s.assetDomainRepository.ListNetworkItems(stageCtx)
		if err != nil {
			return nil, err
		}
		regions = buildAssetDomainNetworkRegions(items)
	}
	matcher := list.NewExclusionMatcher(request.ExcludeTargets)
	allowed := map[string]bool{}
	for _, ip := range ips {
		allowed[ip] = true
	}
	seen := map[string]bool{}
	tcp := []string{}
	batch := []repository.AssetHostPortObservation{}
	passiveBatch := []repository.AssetHostPortObservation{}
	flush := func() error {
		if len(batch) > 0 {
			now := time.Now()
			if err := s.assetHostRepository.SyncObservations(stageCtx, buildAssetHostObservationsFromHostPortObservations(batch, regions), now); err != nil {
				return err
			}
			if err := s.assetHostPortRepository.SyncObservations(stageCtx, batch, now); err != nil {
				return err
			}
			batch = batch[:0]
		}
		if len(passiveBatch) > 0 {
			if err := s.assetHostPortRepository.RecordPassiveObservations(stageCtx, passiveBatch, time.Now()); err != nil {
				return err
			}
			passiveBatch = passiveBatch[:0]
		}
		return nil
	}
	report, err := s.portScanner.Scan(stageCtx, *request.PortScan, ips, request.ExcludeTargets, func(f portscan.Finding) error {
		if !allowed[f.IP] || f.Port < 1 || f.Port > 65535 || (f.Protocol != "tcp" && f.Protocol != "udp") {
			return fmt.Errorf("端口扫描结果超出任务范围")
		}
		endpoint := net.JoinHostPort(f.IP, strconv.Itoa(f.Port))
		if _, deny := matcher.Match(endpoint); deny {
			return nil
		}
		key := f.Protocol + "/" + endpoint
		if seen[key] {
			return nil
		}
		seen[key] = true
		if len(seen) > 1000000 {
			return fmt.Errorf("端口扫描结果超过单任务 1000000 条上限")
		}
		if f.Protocol == "tcp" {
			tcp = append(tcp, endpoint)
		}
		observation := repository.AssetHostPortObservation{IPAddress: f.IP, PortNumber: uint(f.Port), PortProtocol: f.Protocol, Region: assetDomainRegion(f.IP, regions), IsAlive: !f.Passive}
		if f.Passive {
			passiveBatch = append(passiveBatch, observation)
		} else {
			batch = append(batch, observation)
		}
		state.Append("info", "port_scan_result", fmt.Sprintf("发现 %s/%s（被动历史记录=%t）", endpoint, f.Protocol, f.Passive))
		if len(batch)+len(passiveBatch) >= 100 {
			return flush()
		}
		return nil
	})
	if runtime.IsPauseRequested() {
		return nil, errScanTaskPausedBeforeProcess
	}
	if err != nil {
		return nil, fmt.Errorf("端口扫描失败: %w", err)
	}
	if err := flush(); err != nil {
		return nil, fmt.Errorf("端口资产保存失败: %w", err)
	}
	if report.Partial {
		state.Append("warn", "port_scan_partial", "端口扫描达到时间预算，结果可能不完整；未发现端口不视为关闭")
	}
	cached := portScanCheckpoint{Version: 1, Targets: tcp, Partial: report.Partial}
	data, err := json.Marshal(cached)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return nil, err
	}
	state.Append("info", "port_scan_completed", fmt.Sprintf("端口扫描阶段结束：发现 %d 个端口，追加 %d 个 TCP 端点", len(seen), len(tcp)))
	return appendUniquePortTargets(targets, tcp, request.ExcludeTargets), nil
}

func appendUniquePortTargets(original, discovered, exclusions []string) []string {
	result := append([]string{}, original...)
	seen := map[string]bool{}
	for _, v := range original {
		seen[v] = true
	}
	m := list.NewExclusionMatcher(exclusions)
	for _, target := range discovered {
		if _, deny := m.Match(target); deny || seen[target] {
			continue
		}
		seen[target] = true
		result = append(result, target)
	}
	return result
}
