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
	for _, e := range report.Evidence {
		require.Empty(t, e.ServerName)
		require.Equal(t, "negotiated", e.Status, "%+v", e)
		require.Len(t, e.Certificates, 2)
		for _, c := range e.Certificates {
			require.Empty(t, c.DNSNames)
		}
		require.NotEmpty(t, e.KeyExchange)
		versions[e.Version] = true
	}
	require.Len(t, versions, 2)
}

func TestDTLSInventorySuites(t *testing.T) {
	cert := testCertificates(t)[1]
	listener, err := dtls.Listen("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")}, &dtls.Config{Certificates: []tls.Certificate{cert}, CipherSuites: []dtls.CipherSuiteID{dtls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, dtls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}})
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
				_ = conn.(*dtls.Conn).HandshakeContext(ctx)
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); wg.Wait() })
	report := testScan(t, listener.Addr().String(), Options{Protocol: "dtls", BudgetSeconds: 10})
	require.True(t, report.Observed)
	suites := map[string]bool{}
	for _, e := range report.Evidence {
		if e.Status == "negotiated" {
			suites[e.Cipher] = true
			require.Len(t, e.Certificates, 2)
			require.Equal(t, "EC", e.Certificates[0].PublicKey.Algorithm)
		}
	}
	require.Len(t, suites, 2, "%+v", report.Evidence)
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
