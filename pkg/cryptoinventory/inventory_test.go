package cryptoinventory

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func testCertificates(t *testing.T) []tls.Certificate {
	t.Helper()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Inventory test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	var result []tls.Certificate
	for i, key := range []crypto.Signer{rootKey, ec, ed} {
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: "service.example.test"}, DNSNames: []string{"service.example.test", "alternate.example.test"}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, cert, root, key.Public(), rootKey)
		require.NoError(t, err)
		result = append(result, tls.Certificate{Certificate: [][]byte{der, rootDER}, PrivateKey: key})
	}
	return result
}

func testTCPServer(t *testing.T, handler func(net.Conn)) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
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
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				handler(conn)
			}()
		}
	}()
	t.Cleanup(func() { _ = listener.Close(); wg.Wait() })
	return listener
}

func testScan(t *testing.T, address string, opts Options) Report {
	t.Helper()
	host, p, err := net.SplitHostPort(address)
	require.NoError(t, err)
	port, err := strconv.Atoi(p)
	require.NoError(t, err)
	report, err := Scan(t.Context(), host, port, opts, (&net.Dialer{}).DialContext)
	require.NoError(t, err)
	return report
}

func TestTLSInventoryCurrentTargetVersionsSuitesAndChains(t *testing.T) {
	certs := testCertificates(t)
	var namesMu sync.Mutex
	var receivedNames []string
	config := &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13, Certificates: certs, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_RSA_WITH_AES_128_CBC_SHA}}
	config.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		namesMu.Lock()
		receivedNames = append(receivedNames, hello.ServerName)
		namesMu.Unlock()
		for i := range certs {
			if hello.SupportsCertificate(&certs[i]) == nil {
				return &certs[i], nil
			}
		}
		return nil, errors.New("no test certificate matches")
	}
	listener := testTCPServer(t, func(conn net.Conn) { _ = tls.Server(conn, config).Handshake() })
	_, portString, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portString)
	require.NoError(t, err)
	report, err := Scan(t.Context(), "service.example.test", port, Options{Protocol: "tls", ServerNames: []string{"SERVICE.example.test."}, DiscoverNames: true, MaxNames: 1, BudgetSeconds: 15}, func(ctx context.Context, network, address string) (net.Conn, error) {
		require.Equal(t, net.JoinHostPort("service.example.test", portString), address)
		return (&net.Dialer{}).DialContext(ctx, network, listener.Addr().String())
	})
	require.NoError(t, err)
	require.True(t, report.Observed)
	require.False(t, report.Truncated)
	versions := map[string]bool{}
	algorithms := map[string]bool{}
	tls13Ciphers := map[string]bool{}
	names := map[string]bool{}
	for _, e := range report.Evidence {
		if e.Status != "negotiated" {
			continue
		}
		versions[e.Version] = true
		names[e.ServerName] = true
		if e.Version == "TLS 1.3" {
			tls13Ciphers[e.Cipher] = true
		}
		require.Len(t, e.Certificates, 2)
		for i, cert := range e.Certificates {
			require.Equal(t, i, cert.Position)
			require.NotEmpty(t, cert.PublicKey.SPKISHA256)
			require.Greater(t, cert.PublicKey.Bits, 0)
			require.Empty(t, cert.Error)
			require.Empty(t, cert.DNSNames)
		}
		algorithms[e.Certificates[0].PublicKey.Algorithm] = true
		require.Equal(t, "RSA", e.Certificates[1].PublicKey.Algorithm)
	}
	require.Len(t, versions, 4)
	require.Len(t, tls13Ciphers, 3)
	require.Equal(t, map[string]bool{"service.example.test": true}, names)
	namesMu.Lock()
	defer namesMu.Unlock()
	require.NotEmpty(t, receivedNames)
	for _, name := range receivedNames {
		require.Equal(t, "service.example.test", name)
	}
	require.True(t, algorithms["RSA"])
	require.True(t, algorithms["EC"])
	require.True(t, algorithms["Ed25519"])
}

func TestInventoryRejectsOtherSNIWithoutDialing(t *testing.T) {
	for _, host := range []string{"service.example.test", "127.0.0.1", "::1"} {
		_, err := Scan(t.Context(), host, 443, Options{ServerNames: []string{"other.example.test"}}, func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("unexpected dial for another SNI")
			return nil, nil
		})
		require.ErrorContains(t, err, "SNI must match")
	}
}

func TestTLSInventoryEnumeratesGroupsIndependently(t *testing.T) {
	cert := testCertificates(t)[1]
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(tls.VersionName(version), func(t *testing.T) {
			groups := tlsGroups(version)
			config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version, CurvePreferences: groups}
			listener := testTCPServer(t, func(conn net.Conn) { _ = tls.Server(conn, config).Handshake() })
			report := testScan(t, listener.Addr().String(), Options{Protocol: "tls", MaxAttempts: 64, BudgetSeconds: 15})
			observed := map[string]bool{}
			for _, e := range report.Evidence {
				if e.Status == "negotiated" {
					observed[e.KeyExchange] = true
				}
			}
			for _, group := range groups {
				require.True(t, observed[group.String()], "missing %s", group)
			}
			require.Len(t, observed, len(groups))
			require.False(t, report.Truncated)
		})
	}
}

func TestIPInventoryDoesNotExpandSAN(t *testing.T) {
	cert := testCertificates(t)[1]
	var mu sync.Mutex
	var received []string
	listener := testTCPServer(t, func(conn net.Conn) {
		_ = tls.Server(conn, &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			mu.Lock()
			received = append(received, hello.ServerName)
			mu.Unlock()
			return &cert, nil
		}}).Handshake()
	})
	report := testScan(t, listener.Addr().String(), Options{Protocol: "tls", DiscoverNames: true})
	require.True(t, report.Observed)
	require.False(t, report.Truncated)
	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, received)
	for _, name := range received {
		require.Empty(t, name)
	}
	for _, e := range report.Evidence {
		require.Empty(t, e.ServerName)
		for _, c := range e.Certificates {
			require.Empty(t, c.DNSNames)
		}
	}
}

func TestCertificateUnknownOIDAndKeyIdentity(t *testing.T) {
	cert := testCertificates(t)[0]
	original := ReadCertificate(cert.Certificate[0], 0)
	oid, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1})
	require.NoError(t, err)
	unknown, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 99})
	require.NoError(t, err)
	modified := bytes.Replace(cert.Certificate[0], oid, unknown, 1)
	parsed := ReadCertificate(modified, 0)
	require.Empty(t, parsed.Error)
	require.Empty(t, parsed.PublicKey.Algorithm)
	require.Equal(t, "1.2.840.113549.1.1.99", parsed.PublicKey.OID)
	require.NotEqual(t, original.SHA256, parsed.SHA256)
	require.NotEmpty(t, parsed.PublicKey.SPKISHA256)
	require.NotEmpty(t, ReadCertificate([]byte{0x30, 0xff}, 0).Error)
}

// deadlinePendingContext models the interval between a socket deadline firing
// and the context timer publishing cancellation.
type deadlinePendingContext struct {
	context.Context
	deadline time.Time
}

func (c deadlinePendingContext) Deadline() (time.Time, bool) { return c.deadline, true }

func TestBudgetDeadlineBeforeCancellation(t *testing.T) {
	ctx := deadlinePendingContext{Context: context.Background(), deadline: time.Now().Add(-time.Second)}
	require.NoError(t, ctx.Err())
	s := &scanner{ctx: ctx, opts: Options{MaxAttempts: 1}, dial: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("expired budget must not dial")
		return nil, errors.New("unexpected dial")
	}}
	require.True(t, s.finish().Truncated)
	_, _, closeConn, err := s.connect("tcp")
	defer closeConn()
	require.ErrorIs(t, err, errBudget)
	require.Zero(t, s.report.Attempts)
}

func TestBudgetCancellationAndValidation(t *testing.T) {
	var attempts int
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		attempts++
		return nil, errors.New("test refusal")
	}
	report, err := Scan(t.Context(), "127.0.0.1", 443, Options{Protocol: "tls", MaxAttempts: 2}, dial)
	require.NoError(t, err)
	require.Equal(t, 2, attempts)
	require.True(t, report.Truncated)
	require.False(t, report.Observed)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report, err = Scan(ctx, "127.0.0.1", 443, Options{}, dial)
	require.NoError(t, err)
	require.True(t, report.Truncated)
	require.Equal(t, 2, attempts)
	_, err = Scan(t.Context(), "127.0.0.1", 443, Options{ServerNames: []string{"bad\r\n.example.test"}}, dial)
	require.Error(t, err)
	require.Equal(t, 2, attempts)
	listener := testTCPServer(t, func(conn net.Conn) { _, _ = io.Copy(io.Discard, conn) })
	ctx, cancel = context.WithTimeout(t.Context(), 1100*time.Millisecond)
	defer cancel()
	host, p, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(p)
	start := time.Now()
	report, err = Scan(ctx, host, port, Options{Protocol: "ssh"}, (&net.Dialer{}).DialContext)
	require.NoError(t, err)
	require.True(t, report.Truncated)
	require.Less(t, time.Since(start), time.Second)
}
