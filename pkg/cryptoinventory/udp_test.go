package cryptoinventory

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/pion/dtls/v3"
	quic "github.com/quic-go/quic-go"
	"github.com/stretchr/testify/require"
)

func TestQUICInventory(t *testing.T) {
	cert := testCertificates(t)[1]
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, err := listener.Accept(ctx)
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { cancel(); _ = listener.Close(); <-done })
	report := testScan(t, listener.Addr().String(), Options{Protocol: "quic", DiscoverNames: true, BudgetSeconds: 10})
	require.True(t, report.Observed)
	require.False(t, report.Truncated)
	versions := map[string]bool{}
	groups := map[string]bool{}
	for _, e := range report.Evidence {
		require.Empty(t, e.ServerName)
		if e.Status != "negotiated" {
			continue
		}
		require.Len(t, e.Certificates, 2)
		for _, c := range e.Certificates {
			require.Empty(t, c.DNSNames)
		}
		require.NotEmpty(t, e.KeyExchange)
		versions[e.Version] = true
		groups[e.KeyExchange] = true
	}
	require.Len(t, versions, 2)
	for _, group := range tlsGroups(tls.VersionTLS13) {
		require.True(t, groups[group.String()], "%s missing", group)
	}
}

func TestDTLSInventorySuites(t *testing.T) {
	testDTLSInventory(t, nil)
}

func TestDTLSInventoryALPN(t *testing.T) {
	testDTLSInventory(t, []string{"inventory-test"})
}

func testDTLSInventory(t *testing.T, alpn []string) {
	t.Helper()
	cert := testCertificates(t)[1]
	listener, err := dtls.Listen("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}, &dtls.Config{Certificates: []tls.Certificate{cert}, SupportedProtocols: alpn, CipherSuites: []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}})
	require.NoError(t, err)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				client := conn.(*dtls.Conn)
				if err := client.HandshakeContext(ctx); err == nil && len(alpn) > 0 {
					state, ok := client.ConnectionState()
					if !ok || state.NegotiatedProtocol != alpn[0] {
						t.Error("DTLS application protocol was not negotiated")
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); wg.Wait() })
	report := testScan(t, listener.Addr().String(), Options{Protocol: "dtls", ALPN: alpn, BudgetSeconds: 10})
	require.True(t, report.Observed)
	suites := map[string]bool{}
	curves := map[string]bool{}
	for _, e := range report.Evidence {
		if e.Status == "negotiated" {
			suites[e.Cipher] = true
			curves[e.KeyExchange] = true
			require.Len(t, e.Certificates, 2)
			require.Equal(t, "EC", e.Certificates[0].PublicKey.Algorithm)
		}
	}
	require.Len(t, suites, 2, "%+v", report.Evidence)
	require.Equal(t, map[string]bool{"X25519": true, "P-256": true, "P-384": true}, curves)
}

func TestConnectedPacketRejectsDestinationChange(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	conn, err := net.Dial("udp", listener.LocalAddr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = (&connectedPacket{conn}).WriteTo([]byte("test"), &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443})
	require.Error(t, err)
}

func TestQUICInventoryAlternativeGroupsAndApplications(t *testing.T) {
	cert := testCertificates(t)[1]
	for _, tc := range []struct {
		name       string
		group      tls.CurveID
		serverALPN string
		clientALPN []string
	}{
		{"dns-over-quic-p384", tls.CurveP384, "doq", nil},
		{"http3-p521", tls.CurveP521, "h3", nil},
		{"explicit-application", tls.CurveP384, "inventory-test", []string{"inventory-test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{tc.serverALPN}, CurvePreferences: []tls.CurveID{tc.group}}, nil)
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					if _, err := listener.Accept(ctx); err != nil {
						return
					}
				}
			}()
			t.Cleanup(func() { cancel(); _ = listener.Close(); <-done })
			report := testScan(t, listener.Addr().String(), Options{Protocol: "quic", ALPN: tc.clientALPN, BudgetSeconds: 15})
			versions := map[string]bool{}
			for _, e := range report.Evidence {
				if e.Status == "negotiated" {
					require.Equal(t, tc.group.String(), e.KeyExchange)
					versions[e.Version] = true
				}
			}
			require.Len(t, versions, 2, "%+v", report.Evidence)
			require.False(t, report.Truncated)
		})
	}
}
