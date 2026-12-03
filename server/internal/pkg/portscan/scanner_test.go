package portscan

import (
	"context"
	"net"
	"reflect"
	"strconv"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
)

func TestPortScanConfiguration(t *testing.T) {
	c, err := Normalize(&dto.PortScanConfig{Enabled: true, TimingTemplate: new(0), Rate: new(50)})
	if err != nil {
		t.Fatal(err)
	}
	if *c.Rate != 50 || *c.Concurrency != 5 || *c.TimeoutMS != 5000 || *c.TimingTemplate != 0 {
		t.Fatalf("unexpected preset: %+v", c)
	}
	for _, c := range []dto.PortScanConfig{
		{PortMode: "custom", Ports: "/tmp/ports"}, {PortMode: "custom", Ports: "65536"}, {PortMode: "custom", Ports: "443-80"},
		{Rate: new(-1)}, {TimeoutMS: new(0)}, {TimingTemplate: new(6)}, {Retries: new(0)},
		{ScanMode: "udp", Verify: true}, {Passive: true, HostDiscovery: true}, {Passive: true, SmartScan: true},
		{DiscoveryMethods: []string{"icmp_echo"}}, {HostDiscovery: true, DiscoveryMethods: []string{"icmp_address_mask"}},
	} {
		if _, err := Normalize(&c); err == nil {
			t.Fatalf("accepted invalid configuration: %+v", c)
		}
	}
}

func TestPortScanIPSelectionAndExclusions(t *testing.T) {
	targets := []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "example.test", "https://192.0.2.3", "192.0.2.4:443", "192.0.2.1", "::ffff:192.0.2.1"}
	got := IPs(targets, []string{"192.0.2.2", "2001:db8::/32"})
	if !reflect.DeepEqual(got, []string{"192.0.2.1"}) {
		t.Fatalf("targets: %v", got)
	}
	if got := IPs([]string{"2001:db8::1", "2001:db8::2"}, []string{"2001:db8::1"}); !reflect.DeepEqual(got, []string{"2001:db8::2"}) {
		t.Fatalf("IPv6 exact exclusion: %v", got)
	}
	c, err := Normalize(&dto.PortScanConfig{PortMode: "custom", Ports: "80,443", HostDiscovery: true, DiscoveryMethods: []string{"tcp_syn"}})
	if err != nil {
		t.Fatal(err)
	}
	groups, err := groupsFor(context.Background(), *c, []string{"192.0.2.1", "192.0.2.2"}, []string{"192.0.2.1:443"})
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || !reflect.DeepEqual(groups[0].blocked, []string{"443"}) {
		t.Fatalf("groups=%+v", groups)
	}
	o := optionsFor(*c, groups[0], nil)
	configureDiscovery(&o, *c, groups[0].blocked)
	if !reflect.DeepEqual([]string(o.TcpSynPingProbes), []string{"80"}) {
		t.Fatalf("discovery leaked blocked port: %v", o.TcpSynPingProbes)
	}
	ports, err := runner.ParsePorts(&o)
	if err != nil || len(ports) != 1 || ports[0].Port != 80 {
		t.Fatalf("ports=%v err=%v", ports, err)
	}
	groups, err = groupsFor(context.Background(), *c, []string{"192.0.2.1"}, []string{"192.0.2.1:80", "192.0.2.1:443"})
	if err != nil || len(groups) != 0 {
		t.Fatalf("fully excluded group: %v %v", groups, err)
	}
}

func TestPortScanUDPSelection(t *testing.T) {
	for _, mode := range []string{"top100", "top1000", "full", "custom"} {
		config := dto.PortScanConfig{ScanMode: "udp", PortMode: mode}
		if mode == "custom" {
			config.Ports = "53,161"
		}
		c, err := Normalize(&config)
		if err != nil {
			t.Fatal(err)
		}
		o := optionsFor(*c, targetGroup{hosts: []string{"192.0.2.1"}}, nil)
		ports, err := runner.ParsePorts(&o)
		if err != nil || len(ports) == 0 {
			t.Fatalf("ports=%v err=%v", ports, err)
		}
		for _, p := range ports {
			if p.Protocol != protocol.UDP {
				t.Fatalf("TCP port in UDP mode: %v", p)
			}
		}
	}
}

// This test probes only loopback listeners and proves that forbidden endpoints are not dialed.
func TestNaabuConnectAndExcludedPort(t *testing.T) {
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	blocked, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	go func() {
		for {
			c, err := open.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	openPort := open.Addr().(*net.TCPAddr).Port
	blockedPort := blocked.Addr().(*net.TCPAddr).Port
	c := dto.PortScanConfig{Enabled: true, PortMode: "custom", Ports: strconv.Itoa(openPort) + "," + strconv.Itoa(blockedPort), Rate: new(20), Retries: new(1), TimeoutMS: new(200), WarmUpSeconds: new(1)}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var found []Finding
	_, err = NewScanner().Scan(ctx, c, []string{"127.0.0.1", "example.test"}, []string{blocked.Addr().String()}, func(f Finding) error { found = append(found, f); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 1 || found[0].Port != openPort || found[0].Protocol != "tcp" {
		t.Fatalf("found=%+v", found)
	}
	if err := blocked.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := blocked.Accept(); err == nil {
		conn.Close()
		t.Fatal("excluded port was contacted")
	}
}
