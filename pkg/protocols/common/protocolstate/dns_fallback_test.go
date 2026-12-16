package protocolstate

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"ManScan/pkg/types"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestScannerDNSFallback(t *testing.T) {
	// Keep the scanner's resolver list isolated from the host configuration.
	emptyFile := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(emptyFile, nil, 0600))
	t.Setenv("RESOLVERS_PATH", emptyFile)
	var scannerQueries, systemQueries atomic.Int32
	scanner := serveFallbackTestDNS(t, func(req *dns.Msg) *dns.Msg {
		scannerQueries.Add(1)
		response := new(dns.Msg)
		response.SetReply(req)
		for _, question := range req.Question {
			switch question.Name {
			case "primary.example.test.":
				addFallbackTestAddress(response, question, net.IPv4(192, 0, 2, 10))
			case "empty.example.test.":
				// A valid reply with no usable address must also fall back.
			default:
				response.Rcode = dns.RcodeServerFailure
			}
		}
		return response
	})
	system := serveFallbackTestDNS(t, func(req *dns.Msg) *dns.Msg {
		systemQueries.Add(1)
		response := new(dns.Msg)
		response.SetReply(req)
		for _, question := range req.Question {
			switch question.Name {
			case "fallback.example.test.", "empty.example.test.":
				addFallbackTestAddress(response, question, net.IPv4(127, 0, 0, 1))
			default:
				response.Rcode = dns.RcodeNameError
			}
		}
		return response
	})
	// ResolveWithSyscall uses net.LookupIP. Redirect only its transport so the
	// fallback is deterministic and never queries external DNS in this test.
	originalResolver := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, system)
		},
	}
	t.Cleanup(func() { net.DefaultResolver = originalResolver })

	newDialer := func(id string, deny []string) *Dialers {
		require.NoError(t, Init(&types.Options{ExecutionId: id, InternalResolversList: []string{scanner}, ExcludeTargets: deny}))
		t.Cleanup(func() { Close(id) })
		return GetDialersWithId(id)
	}
	dialer := newDialer("dns-fallback-test", nil)
	primary, err := dialer.Fastdialer.GetDNSData("primary.example.test")
	require.NoError(t, err)
	require.Equal(t, []string{"192.0.2.10"}, primary.A)
	require.Zero(t, systemQueries.Load(), "successful scanner DNS must not use fallback")

	for _, host := range []string{"fallback.example.test", "empty.example.test"} {
		beforeScanner, beforeSystem := scannerQueries.Load(), systemQueries.Load()
		local, err := dialer.Fastdialer.GetDNSData(host)
		require.NoError(t, err)
		require.Equal(t, []string{"127.0.0.1"}, local.A)
		require.Greater(t, scannerQueries.Load(), beforeScanner)
		require.Greater(t, systemQueries.Load(), beforeSystem)
	}
	beforeScanner, beforeSystem := scannerQueries.Load(), systemQueries.Load()
	_, err = dialer.Fastdialer.GetDNSData("fallback.example.test")
	require.NoError(t, err)
	require.Equal(t, beforeScanner, scannerQueries.Load(), "fallback results must be cached")
	require.Equal(t, beforeSystem, systemQueries.Load())

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := dialer.Fastdialer.Dial(ctx, "tcp", net.JoinHostPort("fallback.example.test", port))
	require.NoError(t, err)
	require.NoError(t, conn.Close())

	blocked := newDialer("dns-fallback-denied-test", []string{"127.0.0.0/8", "::1/128"})
	_, err = blocked.Fastdialer.Dial(ctx, "tcp", net.JoinHostPort("fallback.example.test", port))
	require.ErrorContains(t, err, "denied")

	_, err = dialer.Fastdialer.GetDNSData("missing.example.test")
	require.Error(t, err, "failure of both resolvers must remain an error")
}

func addFallbackTestAddress(response *dns.Msg, question dns.Question, ip net.IP) {
	if question.Qtype == dns.TypeA {
		response.Answer = append(response.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   ip,
		})
	}
}

func serveFallbackTestDNS(t *testing.T, reply func(*dns.Msg) *dns.Msg) string {
	t.Helper()
	packet, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		if err := w.WriteMsg(reply(req)); err != nil {
			t.Errorf("write DNS response: %v", err)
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
	return packet.LocalAddr().String()
}
