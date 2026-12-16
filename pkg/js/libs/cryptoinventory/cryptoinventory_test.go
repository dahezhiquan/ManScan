package cryptoinventory

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	core "ManScan/pkg/cryptoinventory"
	"ManScan/pkg/protocols/common/protocolstate"
	"ManScan/pkg/types"
	"github.com/miekg/dns"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

func TestProbeRejectsMissingContextInvalidOptionsAndDeniedHost(t *testing.T) {
	_, err := Probe(t.Context(), "127.0.0.1", 443, `{}`)
	require.ErrorContains(t, err, "initialized")
	_, err = Probe(t.Context(), "127.0.0.1", 443, `{"unexpected":true}`)
	require.ErrorContains(t, err, "unknown field")
	_, err = Probe(t.Context(), "127.0.0.1", 443, `{} {}`)
	require.ErrorContains(t, err, "trailing")
	const id = "cryptoinventory-denied-test"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: id, ExcludeTargets: []string{"127.0.0.1"}}))
	t.Cleanup(func() { protocolstate.Close(id) })
	ctx := context.WithValue(t.Context(), "executionId", id)
	_, err = Probe(ctx, "127.0.0.1", 443, `{"protocol":"tls"}`)
	require.Error(t, err)
}

func TestProbeUsesInjectedSessionCancellation(t *testing.T) {
	const id = "cryptoinventory-cancel-test"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: id}))
	t.Cleanup(func() { protocolstate.Close(id) })
	session, cancel := context.WithCancel(t.Context())
	cancel()
	ctx := context.WithValue(context.WithValue(t.Context(), "ctx", session), "executionId", id)
	response, err := Probe(ctx, "127.0.0.1", 443, `{"protocol":"tls"}`)
	require.NoError(t, err)
	var report core.Report
	require.NoError(t, json.Unmarshal([]byte(response), &report))
	require.True(t, report.Truncated)
	require.Zero(t, report.Attempts)
}

func TestValidateInventoryHost(t *testing.T) {
	dnsFailure := errors.New("test resolver unavailable")
	for _, tc := range []struct {
		name       string
		deny       []string
		data       *retryabledns.DNSData
		resolveErr error
		wantError  string
		wantCalls  int
	}{
		{name: "custom DNS address", data: &retryabledns.DNSData{A: []string{"192.0.2.10"}}, wantCalls: 1},
		{name: "IPv6 address", data: &retryabledns.DNSData{AAAA: []string{"2001:db8::10"}}, wantCalls: 1},
		{name: "DNS failure", resolveErr: dnsFailure, wantError: "DNS resolution failed", wantCalls: 1},
		{name: "missing DNS result", wantError: "DNS resolution returned no addresses", wantCalls: 1},
		{name: "empty DNS result", data: &retryabledns.DNSData{}, wantError: "DNS resolution returned no addresses", wantCalls: 1},
		{name: "denied hostname", deny: []string{`^inventory\.example\.test$`}, wantError: "dropped by network policy"},
		{name: "denied addresses", deny: []string{"192.0.2.0/24", "2001:db8::/32"}, data: &retryabledns.DNSData{A: []string{"192.0.2.10"}, AAAA: []string{"2001:db8::10"}}, wantError: "dropped by network policy", wantCalls: 1},
		{name: "one allowed address", deny: []string{"192.0.2.0/24"}, data: &retryabledns.DNSData{A: []string{"192.0.2.10", "198.51.100.10"}}, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, err := networkpolicy.New(networkpolicy.Options{DenyList: tc.deny})
			require.NoError(t, err)
			calls := 0
			err = validateInventoryHost("inventory.example.test", policy, policy, func(host string) (*retryabledns.DNSData, error) {
				require.Equal(t, "inventory.example.test", host)
				calls++
				return tc.data, tc.resolveErr
			})
			require.Equal(t, tc.wantCalls, calls)
			if tc.wantError == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.wantError)
				require.NotContains(t, err.Error(), "%!")
			}
			if tc.resolveErr != nil {
				require.ErrorIs(t, err, dnsFailure)
				require.NotContains(t, err.Error(), "network policy")
			}
		})
	}
	// An uninitialized policy must not resolve or permit a host.
	err := validateInventoryHost("inventory.example.test", nil, nil, func(string) (*retryabledns.DNSData, error) {
		t.Fatal("resolver called without a network policy")
		return nil, nil
	})
	require.ErrorContains(t, err, "dropped by network policy")
}

func TestProbeUsesScannerResolver(t *testing.T) {
	// This name exists only in our local resolver. Both validation and the TCP
	// connection must use that resolver, without requiring system DNS to agree.
	const host = "inventory.example.test"
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		for _, question := range req.Question {
			if question.Name == host+"." && question.Qtype == dns.TypeA {
				response.Answer = append(response.Answer, &dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)})
			}
		}
		if err := w.WriteMsg(response); err != nil {
			t.Errorf("write local DNS reply: %v", err)
		}
	})}
	started := make(chan struct{})
	finished := make(chan error, 1)
	server.NotifyStartedFunc = func() { close(started) }
	go func() { finished <- server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() {
		require.NoError(t, server.Shutdown())
		require.NoError(t, <-finished)
	})
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(tlsServer.Close)
	_, portString, err := net.SplitHostPort(tlsServer.Listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portString)
	require.NoError(t, err)
	const id = "cryptoinventory-resolver-test"
	require.NoError(t, protocolstate.Init(&types.Options{ExecutionId: id}))
	t.Cleanup(func() { protocolstate.Close(id) })
	opts := fastdialer.DefaultOptions
	opts.BaseResolvers = []string{packetConn.LocalAddr().String()}
	opts.ResolversFile = false
	opts.HostsFile = false
	opts.EnableFallback = false
	opts.MaxRetries = 1
	resolverDialer, err := fastdialer.NewDialer(opts)
	require.NoError(t, err)
	dialers := protocolstate.GetDialersWithId(id)
	dialers.Fastdialer.Close()
	dialers.Fastdialer = resolverDialer
	ctx := context.WithValue(t.Context(), "executionId", id)
	response, err := Probe(ctx, host, port, `{"protocol":"tls","max_attempts":2,"budget_seconds":5}`)
	require.NoError(t, err)
	var report core.Report
	require.NoError(t, json.Unmarshal([]byte(response), &report))
	require.True(t, report.Observed)
}
