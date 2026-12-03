// Package portscan adapts naabu to task-scoped ManScan configuration and exclusions.
package portscan

import (
	"fmt"
	"strconv"
	"strings"

	"ManScan/server/internal/model/dto"
)

// Normalize applies timing defaults without overriding explicitly supplied values.
func Normalize(input *dto.PortScanConfig) (*dto.PortScanConfig, error) {
	if input == nil {
		return nil, nil
	}
	c := *input
	c.DiscoveryMethods = append([]string{}, input.DiscoveryMethods...)
	if c.PortMode == "" {
		c.PortMode = "top100"
	}
	if c.ScanMode == "" {
		c.ScanMode = "connect"
	}
	if c.TimingTemplate == nil {
		c.TimingTemplate = new(3)
	}
	if *c.TimingTemplate < 0 || *c.TimingTemplate > 5 {
		return nil, fmt.Errorf("port_scan.timing_template 必须在 0～5 之间")
	}
	// These presets match the pinned naabu v2.8.0 CLI; NewRunner does not apply them.
	presets := [6][5]int{{10, 5, 5000, 1, 5}, {100, 10, 4000, 1, 4}, {400, 15, 3000, 2, 3}, {1000, 25, 1000, 3, 2}, {10000, 50, 700, 2, 1}, {30000, 100, 500, 1, 1}}
	p := presets[*c.TimingTemplate]
	for _, item := range []struct {
		field           **int
		value, min, max int
		name            string
	}{
		{&c.Rate, p[0], 1, 100000, "rate"}, {&c.Concurrency, p[1], 1, 1000, "concurrency"},
		{&c.TimeoutMS, p[2], 100, 60000, "timeout_ms"}, {&c.Retries, p[3], 1, 10, "retries"},
		{&c.WarmUpSeconds, p[4], 1, 30, "warm_up_seconds"}, {&c.SYNWorkers, 1, 1, 256, "syn_workers"},
		{&c.MaxRuntimeSeconds, 0, 0, 86400, "max_runtime_seconds"}, {&c.PredictionThreshold, 20, 0, 100, "prediction_threshold"},
	} {
		value := item.value
		if *item.field != nil {
			value = **item.field
		}
		if value < item.min || value > item.max {
			return nil, fmt.Errorf("port_scan.%s 必须在 %d～%d 之间", item.name, item.min, item.max)
		}
		*item.field = new(value)
	}
	switch c.PortMode {
	case "top100", "top1000", "full":
		if strings.TrimSpace(c.Ports) != "" {
			return nil, fmt.Errorf("port_scan.ports 仅可在 custom 模式设置")
		}
	case "custom":
		ports, err := NormalizePorts(c.Ports)
		if err != nil {
			return nil, fmt.Errorf("port_scan.ports: %w", err)
		}
		c.Ports = ports
	default:
		return nil, fmt.Errorf("port_scan.port_mode 必须为 top100、top1000、full 或 custom")
	}
	switch c.ScanMode {
	case "connect", "syn", "udp":
	default:
		return nil, fmt.Errorf("port_scan.scan_mode 必须为 connect、syn 或 udp")
	}
	if c.ScanMode != "syn" && *c.SYNWorkers != 1 {
		return nil, fmt.Errorf("syn_workers 大于 1 仅适用于 SYN 扫描")
	}
	if c.ScanMode == "udp" && (c.Verify || c.SmartScan) {
		return nil, fmt.Errorf("UDP 模式不支持 TCP 复验或智能扫描")
	}
	if c.Passive && (c.ScanMode != "connect" || c.HostDiscovery || c.Verify || c.SmartScan || *c.MaxRuntimeSeconds != 0) {
		return nil, fmt.Errorf("被动 Shodan 查询须使用 connect 配置，不能同时启用主机发现、TCP 复验、智能扫描或最大发送时长")
	}
	if !c.HostDiscovery && (len(c.DiscoveryMethods) > 0 || c.DiscoverySYNPorts != "" || c.DiscoveryACKPorts != "") {
		return nil, fmt.Errorf("配置发现方式前须启用 host_discovery")
	}
	if c.HostDiscovery && len(c.DiscoveryMethods) == 0 {
		c.DiscoveryMethods = []string{"icmp_echo", "icmp_timestamp", "tcp_syn", "tcp_ack"}
	}
	seen := map[string]bool{}
	methods := make([]string, 0, len(c.DiscoveryMethods))
	for _, method := range c.DiscoveryMethods {
		switch method {
		case "icmp_echo", "icmp_timestamp", "tcp_syn", "tcp_ack", "arp", "ipv6_nd":
		default:
			return nil, fmt.Errorf("不支持的主机发现方式 %q", method)
		}
		if !seen[method] {
			methods = append(methods, method)
			seen[method] = true
		}
	}
	c.DiscoveryMethods = methods
	for _, item := range []struct {
		method string
		field  *string
	}{{"tcp_syn", &c.DiscoverySYNPorts}, {"tcp_ack", &c.DiscoveryACKPorts}} {
		if !seen[item.method] && *item.field != "" {
			return nil, fmt.Errorf("发现端口配置需要选择 %s", item.method)
		}
		if seen[item.method] {
			if *item.field == "" {
				*item.field = "80,443"
			}
			value, err := NormalizePorts(*item.field)
			if err != nil {
				return nil, fmt.Errorf("%s 发现端口: %w", item.method, err)
			}
			*item.field = value
		}
	}
	return &c, nil
}

// NormalizePorts accepts only numeric ports/ranges, never filenames or protocol switches.
func NormalizePorts(value string) (string, error) {
	if len(value) > 65536 {
		return "", fmt.Errorf("端口列表过长")
	}
	items := strings.Split(value, ",")
	for i, item := range items {
		parts := strings.Split(strings.TrimSpace(item), "-")
		if len(parts) > 2 {
			return "", fmt.Errorf("端口列表格式错误")
		}
		last := 0
		for j, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" || strings.IndexFunc(part, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				return "", fmt.Errorf("仅支持数字端口和范围，如 80,443,8000-8100")
			}
			n, err := strconv.Atoi(part)
			if err != nil || n < 1 || n > 65535 || (j > 0 && n < last) {
				return "", fmt.Errorf("端口须为 1～65535，范围起点不能大于终点")
			}
			parts[j] = strconv.Itoa(n)
			last = n
		}
		items[i] = strings.Join(parts, "-")
	}
	return strings.Join(items, ","), nil
}
