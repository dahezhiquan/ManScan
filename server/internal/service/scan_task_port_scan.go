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

	"ManScan/pkg/input/provider/list"
	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/portscan"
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
		if err := json.Unmarshal(data, &cached); err != nil || (cached.Version != 1 && cached.Version != 2) {
			return nil, fmt.Errorf("端口扫描恢复文件无效")
		}
		if cached.Version == 2 {
			state.EndPortScan()
			state.Append("info", "port_scan_cache_reused", "已复用本任务完成的端口扫描阶段")
			return replacePortScanTargets(targets, cached.Targets, request.ExcludeTargets), nil
		}
		// The old resume indices include bare IPs and omit UDP endpoints. Reusing
		// them with the new target list could silently skip discovered services.
		if err := os.Remove(filepath.Join(filepath.Dir(path), "resume.cfg")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("清理旧目标断点失败: %w", err)
		}
		state.Append("info", "port_scan_cache_invalidated", "旧端口缓存缺少协议完整结果，重新执行端口发现并重置主扫描断点")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ips := portscan.IPs(targets, request.ExcludeTargets)
	if len(ips) == 0 {
		state.Append("info", "port_scan_skipped", "输入中没有允许扫描的裸 IP 或网段 IP，已跳过端口扫描；域名及 URL 保留原扫描流程")
		return replacePortScanTargets(targets, nil, request.ExcludeTargets), nil
	}
	if s.portScanner == nil {
		return nil, fmt.Errorf("端口扫描执行器未初始化")
	}
	stageCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !runtime.AttachInterrupt(cancel) {
		return nil, context.Canceled
	}
	defer runtime.ClearInterrupt()
	state.Append("info", "port_scan_started", fmt.Sprintf("端口扫描开始：%d 个 IP，模式 %s，端口选择 %s", len(ips), request.PortScan.ScanMode, request.PortScan.PortMode))
	if request.PortScan.Passive {
		state.Append("info", "port_scan_passive", "查询 Shodan InternetDB 历史端口；发现阶段不写入资产表，候选端点进入后续主动扫描")
	}
	matcher := list.NewExclusionMatcher(request.ExcludeTargets)
	allowed := map[string]bool{}
	for _, ip := range ips {
		allowed[ip] = true
	}
	seen := map[string]bool{}
	pendingVerification := map[string]string{}
	discovered := []string{}
	tcpCount, udpCount := 0, 0
	var lastProgress portscan.RequestProgress
	stageCtx = portscan.WithRequestProgress(stageCtx, func(p portscan.RequestProgress) error {
		if p.Requests < lastProgress.Requests || p.TotalRequests < lastProgress.TotalRequests || p.CompletedRequests < lastProgress.CompletedRequests || p.StageTotal < 0 || p.StageCompleted < 0 || (p.Stage != "host_discovery" && p.Stage != "port_scan") {
			return fmt.Errorf("端口扫描请求统计无效")
		}
		state.AddPortScanStats(p.TotalRequests-lastProgress.TotalRequests, p.Requests-lastProgress.Requests, p.CompletedRequests-lastProgress.CompletedRequests, p.Stage, p.StageTotal, p.StageCompleted, p.Finished)
		lastProgress = p
		state.Append("info", "port_scan_progress", "端口扫描请求统计更新")
		return nil
	})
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
		if f.PendingVerification {
			if _, exists := pendingVerification[key]; !exists {
				if len(seen)+len(pendingVerification) >= 1000000 {
					return fmt.Errorf("端口扫描结果超过单任务 1000000 条上限")
				}
				pendingVerification[key] = endpoint + "/" + f.Protocol
				state.Append("info", "port_scan_result", fmt.Sprintf("发现 %s/%s（主动，待复验）", endpoint, f.Protocol))
			}
			return nil
		}
		seen[key] = true
		if len(seen) > 1000000 {
			return fmt.Errorf("端口扫描结果超过单任务 1000000 条上限")
		}
		if f.Protocol == "udp" {
			discovered = append(discovered, "udp://"+endpoint)
			udpCount++
		} else {
			discovered = append(discovered, endpoint)
			tcpCount++
		}
		source := "主动"
		if f.Passive {
			source = "被动"
		}
		if _, pending := pendingVerification[key]; pending {
			delete(pendingVerification, key)
			state.Append("info", "port_scan_verified", fmt.Sprintf("端口复验通过：%s/%s", endpoint, f.Protocol))
		} else {
			state.Append("info", "port_scan_result", fmt.Sprintf("发现 %s/%s（%s）", endpoint, f.Protocol, source))
		}
		return nil
	}, func(p portscan.DiscoveryProgress) error {
		if p.Completed {
			state.Append("info", "port_scan_host_discovery_completed", fmt.Sprintf("主机发现完成：本次发现 %d 个主机，无响应排除 %d 个", p.Alive, p.Excluded))
		} else {
			state.Append("info", "port_scan_host_discovery_started", fmt.Sprintf("主机发现开始：共 %d 个 IP", p.Targets))
		}
		return nil
	})
	if runtime.IsPauseRequested() {
		return nil, errScanTaskPausedBeforeProcess
	}
	if err != nil {
		return nil, fmt.Errorf("端口扫描失败: %w", err)
	}
	if report.Partial {
		state.Append("warn", "port_scan_partial", "端口扫描达到时间预算，结果可能不完整；未发现端口不视为关闭")
	}
	for _, endpoint := range pendingVerification {
		state.Append("info", "port_scan_verification_failed", fmt.Sprintf("端口未通过复验：%s，未加入后续扫描", endpoint))
	}
	cached := portScanCheckpoint{Version: 2, Targets: discovered, Partial: report.Partial}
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
	state.EndPortScan()
	state.Append("info", "port_scan_completed", fmt.Sprintf("端口扫描阶段结束：共发现 %d 个 TCP 端口，%d 个 UDP 端口", tcpCount, udpCount))
	return replacePortScanTargets(targets, discovered, request.ExcludeTargets), nil
}

// replacePortScanTargets removes bare IPs even when discovery finds no ports.
// UDP keeps its scheme so downstream scanning can select compatible templates.
func replacePortScanTargets(original, discovered, exclusions []string) []string {
	result := make([]string, 0, len(original)+len(discovered))
	seen := map[string]bool{}
	m := list.NewExclusionMatcher(exclusions)
	appendTarget := func(target string) {
		if _, deny := m.Match(target); deny || seen[target] {
			return
		}
		seen[target] = true
		result = append(result, target)
	}
	for _, target := range original {
		if _, err := netip.ParseAddr(target); err != nil {
			appendTarget(target)
		}
	}
	allowed := map[string]bool{}
	for _, ip := range portscan.IPs(original, exclusions) {
		allowed[ip] = true
	}
	for _, target := range discovered {
		endpoint := strings.TrimPrefix(target, "udp://")
		host, port, err := net.SplitHostPort(endpoint)
		n, portErr := strconv.Atoi(port)
		if err != nil || portErr != nil || n < 1 || n > 65535 || !allowed[host] {
			continue
		}
		appendTarget(target)
	}
	return result
}
