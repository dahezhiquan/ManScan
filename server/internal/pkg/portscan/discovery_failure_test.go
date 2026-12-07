package portscan

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
)

func TestDiscoveryICMPEchoEstimateIsOnePerHost(t *testing.T) {
	c, err := Normalize(&dto.PortScanConfig{Enabled: true, HostDiscovery: true, DiscoveryMethods: []string{"icmp_echo"}, ScanMode: "syn", PortMode: "full", Retries: new(3)})
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	for i := 1; i <= 6; i++ {
		hosts = append(hosts, fmt.Sprintf("192.0.2.%d", i))
	}
	o := discoveryOptions(*c, targetGroup{hosts: hosts}, nil)
	total, err := estimateRequests(&o)
	if err != nil || total != 6 {
		t.Fatalf("estimate=%d err=%v", total, err)
	}
}

func TestDiscoveryInitializationFailureHasNoRequests(t *testing.T) {
	original := privileges.IsPrivileged
	privileges.IsPrivileged = false
	defer func() { privileges.IsPrivileged = original }()
	c, err := Normalize(&dto.PortScanConfig{Enabled: true, HostDiscovery: true, DiscoveryMethods: []string{"icmp_echo"}, ScanMode: "syn", PortMode: "full"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var final RequestProgress
	ctx = WithRequestProgress(ctx, func(p RequestProgress) error { final = p; return nil })
	tracker := newRequestTracker(ctx, cancel)
	tracker.begin("host_discovery", 1)
	o := discoveryOptions(*c, targetGroup{hosts: []string{"127.0.0.1"}}, nil)
	err = tracker.run(ctx, &o)
	if closeErr := tracker.close(false); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err == nil || !strings.Contains(err.Error(), "主机发现初始化失败") || final.Requests != 0 || final.TotalRequests != 0 || final.CompletedRequests != 0 || final.Finished {
		t.Fatalf("discovery silently probed ports: progress=%+v error=%v", final, err)
	}
}
