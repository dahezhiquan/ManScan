package scan

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/port"
	"github.com/projectdiscovery/naabu/v2/pkg/protocol"
	"github.com/projectdiscovery/naabu/v2/pkg/result"
)

// Exercise the SYN receive worker directly without raw sockets or network traffic.
func TestTCPResultWorkerStreamsLiveDiscoveries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	responses := make(chan *PkgResult, 2)
	findings := make(chan *result.HostResult, 2)
	s := &Scanner{
		ListenHandler: &ListenHandler{Phase: &Phase{State: Scan}, TcpChan: responses},
		ScanResults:   result.NewResult(),
		OnReceive:     func(f *result.HostResult) { findings <- f },
	}
	done := make(chan struct{})
	go func() { s.TCPResultWorker(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	for _, ip := range []string{"192.0.2.1", "2001:db8::1"} {
		p := &port.Port{Port: 443, Protocol: protocol.TCP}
		response := &PkgResult{port: p, ipv4: ip}
		if ip == "2001:db8::1" {
			response.ipv4, response.ipv6 = "", ip
		}
		responses <- response
		select {
		case f := <-findings:
			if f.IP != ip || len(f.Ports) != 1 || f.Ports[0].Port != 443 {
				t.Fatalf("unexpected discovery: %+v", f)
			}
			if !s.ListenHandler.Phase.Is(Scan) {
				t.Fatal("finding was delayed until scan completion")
			}
		case <-ctx.Done():
			t.Fatal("SYN discovery was not delivered while scanning")
		}
	}
}
