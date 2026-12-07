package portscan

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ManScan/pkg/input/provider/list"
	"ManScan/server/internal/model/dto"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
)

// Finding distinguishes externally reported candidates from actively observed ports.
type Finding struct {
	IP                  string `json:"ip"`
	Port                int    `json:"port"`
	Protocol            string `json:"protocol"`
	Passive             bool   `json:"passive"`
	PendingVerification bool   `json:"pending_verification,omitempty"`
}

// Report describes completion without treating a time-limited scan as exhaustive.
type Report struct {
	Partial bool `json:"partial"`
	Targets int  `json:"targets"`
}

// DiscoveryProgress reports actual host discovery boundaries before port probing.
type DiscoveryProgress struct {
	Completed bool `json:"completed"`
	Targets   int  `json:"targets"`
	Alive     int  `json:"alive"`
	Excluded  int  `json:"excluded"`
}

// Scanner emits discoveries synchronously. PendingVerification findings are
// informational; only accepted findings may become downstream scan targets.
type Scanner interface {
	Scan(context.Context, dto.PortScanConfig, []string, []string, func(Finding) error, func(DiscoveryProgress) error) (Report, error)
}

type sdkScanner struct {
	gate chan struct{}
}

// NewScanner creates a shared adapter. Serialization isolates naabu's process-global raw state.
func NewScanner() Scanner { return &sdkScanner{gate: make(chan struct{}, 1)} }

type targetGroup struct {
	hosts   []string
	blocked []string
}

// IPs selects literal IP inputs only; CIDRs have already been expanded by the task service.
func IPs(targets []string, exclusions []string) []string {
	normalizedExclusions := append([]string{}, exclusions...)
	for i, value := range normalizedExclusions {
		if ip, err := netip.ParseAddr(value); err == nil && ip.Is6() {
			if ip.Is4In6() {
				normalizedExclusions[i] = ip.Unmap().String()
			} else {
				normalizedExclusions[i] = "[" + ip.String() + "]"
			}
		}
	}
	m := list.NewExclusionMatcher(normalizedExclusions)
	seen := map[string]bool{}
	var ips []string
	for _, target := range targets {
		ip, err := netip.ParseAddr(target)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		value := ip.Unmap().String()
		matchValue := value
		if ip.Unmap().Is6() {
			matchValue = "[" + value + "]"
		}
		if _, blocked := m.Match(matchValue); blocked || seen[value] {
			continue
		}
		seen[value] = true
		ips = append(ips, value)
	}
	return ips
}

func (s *sdkScanner) Scan(ctx context.Context, input dto.PortScanConfig, targets, exclusions []string, emit func(Finding) error, progress func(DiscoveryProgress) error) (report Report, err error) {
	c, err := Normalize(&input)
	if err != nil {
		return Report{}, err
	}
	if !c.Enabled {
		return Report{}, nil
	}
	ips := IPs(targets, exclusions)
	report = Report{Targets: len(ips)}
	if len(ips) == 0 {
		return report, nil
	}
	if len(ips) > 65536 {
		return report, fmt.Errorf("单次端口扫描最多支持 65536 个 IP")
	}
	if emit == nil {
		return report, fmt.Errorf("端口扫描结果处理器为空")
	}
	if c.Passive {
		// Do not submit private inventory to the external InternetDB service.
		publicIPs := make([]string, 0, len(ips))
		for _, ip := range ips {
			addr, err := netip.ParseAddr(ip)
			if err != nil || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				continue
			}
			publicIPs = append(publicIPs, ip)
		}
		ips = publicIPs
		if len(ips) == 0 {
			return report, ctx.Err()
		}
	}
	if (c.ScanMode == "syn" || c.HostDiscovery) && (!privileges.IsPrivileged || scan.PkgRouter == nil) {
		return report, fmt.Errorf("SYN/主机发现需要原始报文权限及可用路由，请检查部署环境或改用 TCP Connect")
	}
	// naabu also reads flag.Args() in SDK mode. Reject ambient positional inputs.
	if len(flag.Args()) != 0 {
		return report, fmt.Errorf("naabu SDK 不允许混入服务启动位置参数")
	}
	for _, method := range c.DiscoveryMethods {
		if method == "ipv6_nd" && len(exclusions) > 0 {
			return report, fmt.Errorf("IPv6 组播发现无法保证禁扫目标不收到探测，请改用定向发现方式")
		}
	}
	select {
	case s.gate <- struct{}{}:
		defer func() { <-s.gate }()
	case <-ctx.Done():
		return report, ctx.Err()
	}
	// Passive requests target InternetDB, not the candidate endpoints. Filter their
	// results below and keep one runner so endpoint exclusions do not reset its limiter.
	groups := []targetGroup{{hosts: ips}}
	if !c.Passive {
		groups, err = groupsFor(ctx, *c, ips, exclusions)
		if err != nil {
			return report, err
		}
	}
	matcher := list.NewExclusionMatcher(exclusions)
	selectedOptions := runner.Options{Ports: portsFor(*c)}
	selectedPorts, err := runner.ParsePorts(&selectedOptions)
	if err != nil {
		return report, err
	}
	selected := make(map[string]bool, len(selectedPorts))
	for _, p := range selectedPorts {
		selected[p.Protocol.String()+"/"+strconv.Itoa(p.Port)] = true
	}
	allowed := make(map[string]bool, len(ips))
	for _, ip := range ips {
		allowed[ip] = true
	}
	type findingState struct{ pending, accepted bool }
	seen := map[string]findingState{}
	var mu sync.Mutex
	var callbackErr error
	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	tracker := newRequestTracker(scanCtx, cancel)
	defer finishTracking(tracker, &err)
	callbackError := func() error {
		mu.Lock()
		defer mu.Unlock()
		return callbackErr
	}
	accept := func(hr *result.HostResult, pendingVerification bool) {
		mu.Lock()
		defer mu.Unlock()
		if hr == nil || !allowed[hr.IP] || callbackErr != nil || scanCtx.Err() != nil {
			return
		}
		for _, p := range hr.Ports {
			if p == nil || p.Port < 1 || p.Port > 65535 {
				continue
			}
			endpoint := net.JoinHostPort(hr.IP, strconv.Itoa(p.Port))
			if _, blocked := matcher.Match(endpoint); blocked {
				continue
			}
			proto := p.Protocol.String()
			if !selected[proto+"/"+strconv.Itoa(p.Port)] {
				continue
			}
			key := proto + "/" + endpoint
			// Track discovery and acceptance independently so a live candidate
			// cannot bypass verification or duplicate the final accepted result.
			state := seen[key]
			if state.accepted || (pendingVerification && state.pending) {
				continue
			}
			if pendingVerification {
				state.pending = true
			} else {
				state.accepted = true
			}
			seen[key] = state
			if len(seen) > 1000000 {
				callbackErr = fmt.Errorf("端口扫描结果超过单任务 1000000 条上限")
				cancel()
				return
			}
			if err := emit(Finding{IP: hr.IP, Port: p.Port, Protocol: proto, Passive: c.Passive, PendingVerification: pendingVerification}); err != nil {
				callbackErr = err
				cancel()
				return
			}
		}
	}
	// Discover separately so TCP Connect/UDP and scans of <=2 ports retain discovery semantics.
	if c.HostDiscovery {
		var options []runner.Options
		for _, group := range groups {
			options = append(options, discoveryOptions(*c, group, exclusions))
		}
		total, err := estimateGroups(options)
		if err != nil {
			return report, err
		}
		tracker.begin("host_discovery", total)
		if err := discoverHosts(scanCtx, *c, groups, exclusions, progress, tracker.run); err != nil {
			return report, err
		}
	}
	var portOptions []runner.Options
	for _, group := range groups {
		portOptions = append(portOptions, optionsFor(*c, group, exclusions))
	}
	total, err := estimateGroups(portOptions)
	if err != nil {
		return report, err
	}
	tracker.begin("port_scan", total)
	var deadline time.Time
	if *c.MaxRuntimeSeconds > 0 {
		deadline = time.Now().Add(time.Duration(*c.MaxRuntimeSeconds) * time.Second)
	}
	for _, group := range groups {
		if len(group.hosts) == 0 {
			continue
		}
		if err := scanCtx.Err(); err != nil {
			if callbackErr := callbackError(); callbackErr != nil {
				return report, callbackErr
			}
			return report, err
		}
		o := optionsFor(*c, group, exclusions)
		if !deadline.IsZero() {
			o.MaxRuntime = time.Until(deadline)
			if o.MaxRuntime <= 0 {
				report.Partial = true
				break
			}
		}
		o.OnReceive = func(hr *result.HostResult) { accept(hr, c.Verify) }
		o.OnResult = func(hr *result.HostResult) { accept(hr, false) }
		if err := tracker.run(scanCtx, &o); err != nil {
			if callbackErr := callbackError(); callbackErr != nil {
				return report, callbackErr
			}
			return report, err
		}
		// naabu does not expose budget exhaustion as a result; elapsed budget is conservatively partial.
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			report.Partial = true
		}
	}
	if callbackErr := callbackError(); callbackErr != nil {
		return report, callbackErr
	}
	return report, ctx.Err()
}

// discoverHosts filters every group to responsive hosts, including empty results.
// Counts cover only eligible targets; banned targets never count as unresponsive.
func discoverHosts(ctx context.Context, c dto.PortScanConfig, groups []targetGroup, exclusions []string, progress func(DiscoveryProgress) error, run func(context.Context, *runner.Options) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	p := DiscoveryProgress{}
	for _, group := range groups {
		p.Targets += len(group.hosts)
	}
	if p.Targets == 0 {
		return nil
	}
	if progress != nil {
		if err := progress(p); err != nil {
			return err
		}
	}
	for i := range groups {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(groups[i].hosts) == 0 {
			continue
		}
		o := discoveryOptions(c, groups[i], exclusions)
		if !hasDiscovery(o) {
			return fmt.Errorf("禁扫规则排除了全部主机发现端口，请选择 ICMP 或其他发现方式")
		}
		var mu sync.Mutex
		live := make(map[string]bool, len(groups[i].hosts))
		for _, ip := range groups[i].hosts {
			live[ip] = false
		}
		o.OnResult = func(hr *result.HostResult) {
			if hr != nil {
				mu.Lock()
				if _, allowed := live[hr.IP]; allowed {
					live[hr.IP] = true
				}
				mu.Unlock()
			}
		}
		if err := run(ctx, &o); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		filtered := []string{}
		mu.Lock()
		for _, ip := range groups[i].hosts {
			if live[ip] {
				filtered = append(filtered, ip)
			}
		}
		mu.Unlock()
		p.Alive += len(filtered)
		groups[i].hosts = filtered
	}
	p.Completed = true
	p.Excluded = p.Targets - p.Alive
	if progress != nil {
		return progress(p)
	}
	return nil
}

func runSDK(ctx context.Context, options *runner.Options) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	r, err := runner.NewRunner(options)
	if err != nil {
		if options.OnlyHostDiscovery {
			return fmt.Errorf("主机发现初始化失败，请检查原始报文权限、路由和抓包环境: %w", err)
		}
		return err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	err = r.RunEnumeration(ctx)
	return errors.Join(err, ctx.Err())
}

func portsFor(c dto.PortScanConfig) string {
	value := c.Ports
	switch c.PortMode {
	case "top100":
		value = runner.NmapTop100
	case "top1000":
		value = runner.NmapTop1000
	case "full":
		value = runner.Full
	}
	if c.ScanMode == "udp" {
		items := strings.Split(value, ",")
		for i := range items {
			items[i] = "u:" + items[i]
		}
		value = strings.Join(items, ",")
	}
	return value
}

func optionsFor(c dto.PortScanConfig, g targetGroup, exclusions []string) runner.Options {
	typeValue := runner.ConnectScan
	if c.ScanMode == "syn" {
		typeValue = runner.SynScan
	}
	blocked := append([]string{}, g.blocked...)
	if c.ScanMode == "udp" {
		for i := range blocked {
			blocked[i] = "u:" + blocked[i]
		}
	}
	// Only IP/CIDR exclusions go to naabu; regex and endpoint rules are applied by groupsFor.
	var excludeIPs []string
	for _, raw := range exclusions {
		if ip, err := netip.ParseAddr(raw); err == nil {
			excludeIPs = append(excludeIPs, ip.String())
			continue
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			excludeIPs = append(excludeIPs, prefix.Masked().String())
		}
	}
	return runner.Options{
		// The SDK does not apply the CLI's automatic stream mode for passive queries.
		Passive: c.Passive, Stream: c.Passive,
		Host: g.hosts, Ports: portsFor(c), ExcludePorts: blocked, ExcludeIps: strings.Join(excludeIPs, ","), ScanType: typeValue,
		Rate: *c.Rate, RateSet: true, Threads: *c.Concurrency, TxWorkers: *c.SYNWorkers,
		Timeout: time.Duration(*c.TimeoutMS) * time.Millisecond, Retries: *c.Retries, WarmUpTime: *c.WarmUpSeconds,
		MaxRuntime: time.Duration(*c.MaxRuntimeSeconds) * time.Second, Verify: c.Verify,
		SmartScan: c.SmartScan, PredictionThreshold: *c.PredictionThreshold, NoPortPriority: c.NoPortPriority, TimingTemplate: *c.TimingTemplate,
		DisableStdout: true, DisableStdin: true, DisableUpdateCheck: true, IPVersion: []string{"4", "6"},
	}
}

func groupsFor(ctx context.Context, c dto.PortScanConfig, ips, exclusions []string) ([]targetGroup, error) {
	var endpointExclusions []string
	for _, raw := range exclusions {
		if _, err := netip.ParseAddr(raw); err == nil {
			continue
		}
		if _, err := netip.ParsePrefix(raw); err == nil {
			continue
		}
		// Bare host rules have already been applied by IPs; only endpoint/regex
		// rules need the more expensive per-port pass.
		if strings.Contains(raw, ":") || strings.ContainsAny(raw, `*+?[](){}|^$\`) {
			endpointExclusions = append(endpointExclusions, raw)
		}
	}
	if len(endpointExclusions) == 0 {
		return []targetGroup{{hosts: ips}}, nil
	}
	matcher := list.NewExclusionMatcher(endpointExclusions)
	options := runner.Options{Ports: portsFor(c)}
	ports, err := runner.ParsePorts(&options)
	if err != nil {
		return nil, err
	}
	candidates := map[int]bool{}
	selected := map[int]bool{}
	for _, p := range ports {
		candidates[p.Port] = true
		selected[p.Port] = true
	}
	// v2.8.0 smart scanning only changes the selected ports' ordering.
	for _, value := range []string{c.DiscoverySYNPorts, c.DiscoveryACKPorts} {
		if value != "" {
			o := runner.Options{Ports: value}
			ps, err := runner.ParsePorts(&o)
			if err != nil {
				return nil, err
			}
			for _, p := range ps {
				candidates[p.Port] = true
			}
		}
	}
	ordered := make([]int, 0, len(candidates))
	for p := range candidates {
		ordered = append(ordered, p)
	}
	sort.Ints(ordered)
	groups := []targetGroup{}
	index := map[string]int{}
	for _, ip := range ips {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		blocked := []string{}
		blockedSelected := 0
		for _, p := range ordered {
			if p%256 == 0 {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			}
			if _, deny := matcher.Match(net.JoinHostPort(ip, strconv.Itoa(p))); deny {
				blocked = append(blocked, strconv.Itoa(p))
				if selected[p] {
					blockedSelected++
				}
			}
		}
		if blockedSelected == len(selected) {
			continue
		}
		key := strings.Join(blocked, ",")
		i, ok := index[key]
		if !ok {
			i = len(groups)
			index[key] = i
			groups = append(groups, targetGroup{blocked: blocked})
		}
		groups[i].hosts = append(groups[i].hosts, ip)
	}
	return groups, nil
}

func configureDiscovery(o *runner.Options, c dto.PortScanConfig, blocked []string) {
	denied := map[string]bool{}
	for _, p := range blocked {
		denied[p] = true
	}
	filter := func(value string) []string {
		o := runner.Options{Ports: value}
		ps, err := runner.ParsePorts(&o)
		if err != nil {
			return nil
		}
		var result []string
		for _, p := range ps {
			value := strconv.Itoa(p.Port)
			if !denied[value] {
				result = append(result, value)
			}
		}
		return result
	}
	for _, method := range c.DiscoveryMethods {
		switch method {
		case "icmp_echo":
			o.IcmpEchoRequestProbe = true
		case "icmp_timestamp":
			o.IcmpTimestampRequestProbe = true
		case "tcp_syn":
			o.TcpSynPingProbes = filter(c.DiscoverySYNPorts)
		case "tcp_ack":
			o.TcpAckPingProbes = filter(c.DiscoveryACKPorts)
		case "arp":
			o.ArpPing = true
		case "ipv6_nd":
			o.IPv6NeighborDiscoveryPing = true
		}
	}
}

func hasDiscovery(o runner.Options) bool {
	return o.IcmpEchoRequestProbe || o.IcmpTimestampRequestProbe || o.ArpPing || o.IPv6NeighborDiscoveryPing || len(o.TcpSynPingProbes) > 0 || len(o.TcpAckPingProbes) > 0
}

func discoveryOptions(c dto.PortScanConfig, group targetGroup, exclusions []string) runner.Options {
	o := optionsFor(c, group, exclusions)
	o.ScanType = runner.SynScan
	o.OnlyHostDiscovery = true
	o.Verify = false
	o.SmartScan = false
	o.MaxRuntime = 0
	configureDiscovery(&o, c, group.blocked)
	return o
}
