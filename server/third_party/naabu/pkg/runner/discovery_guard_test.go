package runner

import (
	"context"
	"strings"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/scan"
)

func TestDiscoveryEnumerationNeverFallsThroughToPortScan(t *testing.T) {
	for _, only := range []bool{true, false} {
		o := &Options{OnlyHostDiscovery: only, WithHostDiscovery: !only, ScanType: ConnectScan}
		// A nil scanner proves the rejection precedes any transport access.
		r := &Runner{options: o}
		if err := r.RunEnumeration(context.Background()); err == nil || !strings.Contains(err.Error(), "refusing to fall back") {
			t.Fatalf("only=%t error=%v", only, err)
		}
	}
}

func TestDiscoveryRunnerRejectsMissingRawPrivileges(t *testing.T) {
	original := privileges.IsPrivileged
	privileges.IsPrivileged = false
	defer func() { privileges.IsPrivileged = original }()
	for _, only := range []bool{true, false} {
		probes := 0
		o := &Options{OnlyHostDiscovery: only, WithHostDiscovery: !only, IcmpEchoRequestProbe: true, ScanType: SynScan, Host: []string{"192.0.2.1"}, Ports: Full, Rate: 100, DisableStdout: true, DisableStdin: true, OnProbe: func(bool) { probes++ }}
		r, err := NewRunner(o)
		if r != nil {
			if closeErr := r.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}
		if err == nil || r != nil || probes != 0 || o.ScanType != SynScan {
			t.Fatalf("discovery initialization fell back: runner=%v error=%v probes=%d type=%s", r, err, probes, o.ScanType)
		}
	}
}

func TestExplicitICMPEchoDoesNotEnableOtherProbes(t *testing.T) {
	for _, ports := range []string{"80", "80,443", Full} {
		o := &Options{OnlyHostDiscovery: true, IcmpEchoRequestProbe: true, Ports: ports, ScanType: SynScan}
		parsed, err := ParsePorts(o)
		if err != nil {
			t.Fatal(err)
		}
		o.configureHostDiscovery(parsed)
		if !o.OnlyHostDiscovery || !o.IcmpEchoRequestProbe || o.IcmpTimestampRequestProbe || o.IcmpAddressMaskRequestProbe || o.ArpPing || o.IPv6NeighborDiscoveryPing || len(o.TcpSynPingProbes)+len(o.TcpAckPingProbes) != 0 {
			t.Fatalf("unexpected discovery probes for %s", ports)
		}
	}
}

func TestDiscoveryEnumerationRejectsLostRoute(t *testing.T) {
	original := scan.PkgRouter
	scan.PkgRouter = nil
	defer func() { scan.PkgRouter = original }()
	r := &Runner{options: &Options{OnlyHostDiscovery: true, ScanType: SynScan}}
	if err := r.RunEnumeration(context.Background()); err == nil {
		t.Fatal("lost route allowed enumeration")
	}
}
