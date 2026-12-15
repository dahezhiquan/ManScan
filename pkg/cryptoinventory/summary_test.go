package cryptoinventory

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func summaryTestChain() []Certificate {
	var chain []Certificate
	for i := 0; i < 4; i++ {
		chain = append(chain, Certificate{Position: i, SHA256: fmt.Sprintf("%064x", i+1), PublicKey: PublicKey{Algorithm: "RSA", OID: "1.2.840.113549.1.1.1", Bits: 2048, SPKISHA256: fmt.Sprintf("test-public-key-%d", i)}, DNSNames: []string{"service.example.test", "unrelated.example.test"}})
	}
	return chain
}

func TestSummaryDeduplicatesCertificatesAndPreservesNegotiations(t *testing.T) {
	r := Report{Observed: true, Endpoint: "service.example.test:443", Attempts: 38, Truncated: true, Limitations: []string{"test coverage limit"}}
	chain := summaryTestChain()
	for i := 0; i < 28; i++ {
		version := "TLS 1.2"
		profile := "default"
		if i%2 == 1 {
			version = "TLS 1.3"
			profile = "rsa"
		}
		r.Evidence = append(r.Evidence, Evidence{Protocol: "tls", ServerName: "service.example.test", Status: "negotiated", Version: version, Cipher: fmt.Sprintf("suite-%d", i%4), KeyExchange: "X25519", Profile: profile, Certificates: chain})
	}
	for i := 0; i < 3; i++ {
		r.Evidence = append(r.Evidence, Evidence{Protocol: "tls", ServerName: "service.example.test", Status: "failed", Version: "TLS 1.3", Profile: "ecdsa", Error: "no compatible certificate"})
	}
	summary := r.Summary()
	require.True(t, summary.Observed)
	require.True(t, summary.Truncated)
	require.Equal(t, 38, summary.Attempts)
	require.Equal(t, r.Limitations, summary.Limitations)
	require.Len(t, summary.Evidence, 1)
	e := summary.Evidence[0]
	require.Equal(t, "negotiated", e.Status)
	require.Equal(t, map[string]int{"negotiated": 28, "failed": 3}, e.Outcomes)
	require.Len(t, e.Certificates, 4)
	require.Len(t, e.CertificateChains, 1)
	require.Equal(t, []string{"c1", "c2", "c3", "c4"}, e.CertificateChains[0].Certificates)
	require.Len(t, e.Exchanges, 2)
	require.ElementsMatch(t, []string{"suite-0", "suite-2"}, e.Exchanges[0].Ciphers)
	require.ElementsMatch(t, []string{"suite-1", "suite-3"}, e.Exchanges[1].Ciphers)
	for _, exchange := range e.Exchanges {
		require.Equal(t, 14, exchange.Count)
		require.Equal(t, "chain1", exchange.CertificateChain)
	}
	require.Len(t, e.Issues, 1)
	require.Equal(t, 3, e.Issues[0].Count)
	raw, err := json.Marshal(r)
	require.NoError(t, err)
	compact, err := json.Marshal(summary)
	require.NoError(t, err)
	require.Less(t, len(compact), len(raw)/4)
	for _, cert := range chain {
		require.Equal(t, 1, strings.Count(string(compact), cert.SHA256))
	}
	require.NotContains(t, string(compact), "dns_names")
	require.NotContains(t, string(compact), "unrelated.example.test")
	require.NotEmpty(t, r.Evidence[0].Certificates[0].DNSNames, "summarizing must not mutate its input")
	t.Logf("28 handshakes + 3 failures: %d -> %d JSON bytes", len(raw), len(compact))
}

func TestSummaryKeepsDifferentChainsAndEvidenceStrength(t *testing.T) {
	chain := summaryTestChain()
	other := append([]Certificate(nil), chain...)
	other[0].SHA256 = fmt.Sprintf("%064x", 99)
	r := Report{Evidence: []Evidence{
		{Protocol: "tls", Status: "negotiated", Version: "TLS 1.3", Cipher: "suite-a", KeyExchange: "X25519", Certificates: chain, Profile: "default"},
		{Protocol: "tls", Status: "negotiated", Version: "TLS 1.3", Cipher: "suite-a", KeyExchange: "X25519", Certificates: chain, Profile: "rsa"},
		{Protocol: "tls", Status: "negotiated", Version: "TLS 1.3", Cipher: "suite-b", KeyExchange: "P-256", Certificates: other},
		{Protocol: "tls", Status: "certificate_received", Version: "TLS 1.3", Certificates: chain, Error: "client certificate required"},
	}}
	e := r.Summary().Evidence[0]
	require.Len(t, e.Certificates, 5)
	require.Len(t, e.CertificateChains, 2)
	require.Len(t, e.Exchanges, 3)
	require.Equal(t, []string{"c5", "c2", "c3", "c4"}, e.CertificateChains[1].Certificates)
	require.Equal(t, []string{"default", "rsa"}, e.Exchanges[0].Profiles)
	require.Equal(t, []string{"suite-a"}, e.Exchanges[0].Ciphers)
	require.Equal(t, "certificate_received", e.Exchanges[2].Status)
	require.Empty(t, e.Exchanges[2].Ciphers)
	require.Equal(t, "chain1", e.Issues[0].CertificateChain)
	require.Empty(t, e.KeyExchange, "different negotiated groups must not become one algorithm")
}

func TestSummarySSHAndIKECompatibility(t *testing.T) {
	key := &PublicKey{Algorithm: "ssh-ed25519", Bits: 256, SHA256: "SHA256:test-key"}
	r := Report{Evidence: []Evidence{
		{Protocol: "ssh", Status: "negotiated", KeyExchange: "curve25519-sha256", HostKey: key, HostKeyAlgorithm: "ssh-ed25519", OfferedHostKeys: []string{"ssh-ed25519", "future-key"}, OfferedKex: []string{"curve25519-sha256", "future-kex"}},
		{Protocol: "ssh", Status: "key_received", HostKey: key, Error: "connection closed", OfferedHostKeys: []string{"future-key"}},
		{Protocol: "ikev2", Status: "key_exchange_received", KeyExchange: "ECP-256"},
		{Protocol: "ikev2", Status: "key_exchange_received", KeyExchange: "MODP-2048"},
		{Protocol: "ikev2", Status: "offered", OfferedKex: []string{"ECP-256"}},
	}}
	summary := r.Summary()
	require.Len(t, summary.Evidence, 4)
	ssh := summary.Evidence[0]
	require.Len(t, ssh.HostKeys, 1)
	require.Len(t, ssh.Exchanges, 2)
	require.Equal(t, "k1", ssh.Exchanges[1].HostKey)
	require.Equal(t, "curve25519-sha256", ssh.KeyExchange)
	require.Equal(t, []string{"ssh-ed25519", "future-key"}, ssh.OfferedHostKeys)
	require.Contains(t, ssh.OfferedKex, "future-kex")
	for _, e := range summary.Evidence[1:3] {
		require.Equal(t, "key_exchange_received", e.Status)
		require.NotEmpty(t, e.KeyExchange)
	}
	require.Equal(t, "offered", summary.Evidence[3].Status)
	require.Empty(t, summary.Evidence[3].KeyExchange)
	empty, err := json.Marshal((Report{}).Summary())
	require.NoError(t, err)
	require.Contains(t, string(empty), `"evidence":[]`)
}
