package javascript_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ManScan/internal/tests/testutils"
	"ManScan/pkg/cryptoinventory"
	"ManScan/pkg/output"
	"ManScan/pkg/progress"
	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/protocols/javascript"
	"ManScan/pkg/templates"
	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
	sshserver "golang.org/x/crypto/ssh"
)

type inventoryProgress struct {
	progress.Progress
	attempts int
}

func (p *inventoryProgress) IncrementActualRequests() { p.attempts++ }

func TestCryptoInventoryTemplates(t *testing.T) {
	// Integration templates live in the separate template repository.
	folder := os.Getenv("MANSCAN_TEMPLATES_DIR")
	if folder == "" {
		folder = filepath.Join("..", "..", "..", "..", "manscan-templates", "network", "enumeration")
		if _, err := os.Stat(folder); os.IsNotExist(err) {
			t.Skip("set MANSCAN_TEMPLATES_DIR to the inventory template directory")
		} else {
			require.NoError(t, err)
		}
	}
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "crypto-inventory-template-test"
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	opts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "crypto-inventory-test"})
	opts.JsCompiler = templates.GetJsCompiler()
	opts.Parser = templates.NewParser()
	opts.Verified = true
	counter := &inventoryProgress{Progress: opts.Progress}
	opts.Progress = counter
	for _, suffix := range []string{"", "-quic", "-dtls", "-ikev2"} {
		path := filepath.Join(folder, "asymmetric-crypto-inventory"+suffix+".yaml")
		tmpl, err := templates.Parse(path, nil, opts)
		require.NoError(t, err)
		require.NotNil(t, tmpl)
		require.Equal(t, suffix != "", tmpl.SupportsUDP())
		t.Run("projection"+suffix, func(t *testing.T) {
			if suffix == "-ikev2" {
				return
			}
			request := tmpl.RequestsJavascript[0]
			cert := cryptoinventory.Certificate{SHA256: "certificate-a", PublicKey: cryptoinventory.PublicKey{Algorithm: "RSA", OID: "1.2.840.113549.1.1.1", Bits: 2048}, DNSNames: []string{"unrelated.example.test"}}
			other := cert
			other.SHA256 = "certificate-b"
			// Distinct certificates with the same public key must both survive.
			for _, tc := range []struct {
				name     string
				evidence []cryptoinventory.Evidence
				count    int
			}{
				{"shared-chain", []cryptoinventory.Evidence{
					{Protocol: "tls", Certificates: []cryptoinventory.Certificate{cert, other}},
					{Protocol: "quic", Certificates: []cryptoinventory.Certificate{cert}},
					{Protocol: "tls", Error: "probe failed"},
				}, 2},
				{"no-key-evidence", []cryptoinventory.Evidence{{Protocol: "ssh", Status: "failed", Error: "connection failed"}, {Protocol: "ikev2", KeyExchange: "group14"}}, 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					raw, err := json.Marshal(cryptoinventory.Report{Attempts: 34, Truncated: true, Limitations: []string{"coverage"}, Evidence: tc.evidence})
					require.NoError(t, err)
					runtime := goja.New()
					require.NoError(t, runtime.Set("require", func(string) map[string]any {
						return map[string]any{"Probe": func(string, int, string) string { return string(raw) }}
					}))
					var response string
					require.NoError(t, runtime.Set("Export", func(value string) { response = value }))
					for key, value := range map[string]any{"Host": "example.test", "Port": 443, "Protocol": "auto", "ALPN": "", "MaxAttempts": 64, "BudgetSeconds": 15, "TimeoutSeconds": 2} {
						require.NoError(t, runtime.Set(key, value))
					}
					_, err = runtime.RunString(request.Code)
					require.NoError(t, err)
					var got []map[string]any
					require.NoError(t, json.Unmarshal([]byte(response), &got))
					certCount, chainCount := 0, 0
					for _, item := range got {
						if item["protocol"] != nil {
							require.NotEmpty(t, item["certificate_chains"])
							chainCount++
							continue
						}
						certCount++
						require.Len(t, item, 2)
						require.NotEmpty(t, item["sha256"])
						require.NotEmpty(t, item["public_key"])
					}
					require.Equal(t, tc.count, certCount)
					if tc.count > 0 {
						require.Equal(t, 2, chainCount)
					} else {
						require.Empty(t, got)
					}
					require.NotContains(t, response, "unrelated.example.test")
					data := map[string]any{"response": response}
					matched, _ := request.Match(data, request.CompiledOperators.Matchers[0])
					require.Equal(t, tc.count > 0, matched)
					extracts := request.Extract(data, request.CompiledOperators.Extractors[0])
					require.Len(t, extracts, 1)
					for value := range extracts {
						require.JSONEq(t, response, value)
					}
					if tc.count == 0 {
						require.Equal(t, "[]", response)
					}
				})
			}
		})
		t.Run("key-exchange"+suffix, func(t *testing.T) { testInventoryKeyExchange(t, tmpl.RequestsJavascript[0], suffix) })
		if suffix != "-ikev2" {
			t.Run("certificate-details"+suffix, func(t *testing.T) { testInventoryCertificateDetails(t, tmpl.RequestsJavascript[0], suffix) })
		}
		if suffix != "" {
			continue
		}
		t.Run("ssh", func(t *testing.T) { testSSHInventoryTemplate(t, tmpl.RequestsJavascript[0]) })
		for _, tc := range []struct {
			name   string
			config *tls.Config
			rsa    bool
		}{
			{name: "tls-default"},
			{name: "tls-rsa", config: &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}}, rsa: true},
			{name: "tls-ecdhe-rsa", config: &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				testTLSInventoryTemplate(t, tmpl.RequestsJavascript[0], tc.config, tc.rsa)
			})
		}
		require.Greater(t, counter.attempts, 1, "enumeration is still accounted internally")
	}
}

// Exercise the real template against both report formats and a local SSH server.
func testSSHInventoryTemplate(t *testing.T, request *javascript.Request) {
	key := cryptoinventory.PublicKey{Algorithm: "ssh-ed25519", Bits: 256, SHA256: "SHA256:test-key", SPKISHA256: "test-spki"}
	report := cryptoinventory.Report{Attempts: 5, Truncated: true, Evidence: []cryptoinventory.Evidence{
		{Protocol: "ssh", Status: "negotiated", HostKey: &key, HostKeyAlgorithm: "ssh-ed25519", KeyExchange: "curve25519-sha256", Cipher: "aes128-ctr", OfferedHostKeys: []string{"ssh-ed25519", "future-key@example.test"}, OfferedKex: []string{"curve25519-sha256", "future-kex@example.test", "ext-info-s", "kex-strict-s-v00@openssh.com"}},
		{Protocol: "ssh", Status: "negotiated", HostKey: &key, HostKeyAlgorithm: "ssh-ed25519", KeyExchange: "curve25519-sha256"},
		{Protocol: "ssh", Status: "key_received", HostKey: &key, HostKeyAlgorithm: "not-negotiated", KeyExchange: "not-completed", Error: "handshake failed"},
	}}
	for name, input := range map[string]any{"raw": report, "summary": report.Summary()} {
		t.Run(name, func(t *testing.T) {
			response := runInventoryProjection(t, request.Code, input)
			var got []struct {
				Protocol           string                      `json:"protocol"`
				HostKeys           []cryptoinventory.PublicKey `json:"host_keys"`
				NegotiatedHostKeys []string                    `json:"negotiated_host_key_algorithms"`
				NegotiatedKex      []string                    `json:"negotiated_kex"`
				OfferedHostKeys    []string                    `json:"offered_host_keys"`
				OfferedKex         []string                    `json:"offered_kex"`
			}
			require.NoError(t, json.Unmarshal([]byte(response), &got))
			require.Len(t, got, 1)
			require.Equal(t, "ssh", got[0].Protocol)
			require.Equal(t, []cryptoinventory.PublicKey{key}, got[0].HostKeys)
			require.Equal(t, []string{"ssh-ed25519"}, got[0].NegotiatedHostKeys)
			require.Equal(t, []string{"curve25519-sha256"}, got[0].NegotiatedKex)
			require.Equal(t, []string{"ssh-ed25519", "future-key@example.test"}, got[0].OfferedHostKeys)
			require.Equal(t, []string{"curve25519-sha256", "future-kex@example.test"}, got[0].OfferedKex)
			for _, excluded := range []string{"attempts", "truncated", "aes128", "handshake failed", "not-negotiated", "not-completed", "ext-info", "kex-strict", `"id"`} {
				require.NotContains(t, response, excluded)
			}
			data := map[string]any{"response": response}
			matched, _ := request.Match(data, request.CompiledOperators.Matchers[0])
			require.True(t, matched)
			extracted := request.Extract(data, request.CompiledOperators.Extractors[0])
			require.Len(t, extracted, 1)
			for value := range extracted {
				require.JSONEq(t, response, value)
			}
		})
	}
	t.Run("offers-without-common-algorithm", func(t *testing.T) {
		input := cryptoinventory.Report{Evidence: []cryptoinventory.Evidence{{Protocol: "ssh", Status: "offered", Error: "no common algorithm", OfferedHostKeys: []string{"future-key@example.test"}, OfferedKex: []string{"future-kex@example.test"}}}}
		response := runInventoryProjection(t, request.Code, input.Summary())
		require.JSONEq(t, `[{"protocol":"ssh","offered_host_keys":["future-key@example.test"],"offered_kex":["future-kex@example.test"]}]`, response)
		matched, _ := request.Match(map[string]any{"response": response}, request.CompiledOperators.Matchers[0])
		require.True(t, matched)
	})
	t.Run("local-server", func(t *testing.T) {
		_, ed, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		config := &sshserver.ServerConfig{NoClientAuth: true}
		for _, privateKey := range []any{ed, ec} {
			signer, err := sshserver.NewSignerFromKey(privateKey)
			require.NoError(t, err)
			config.AddHostKey(signer)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					_ = conn.Close()
					continue
				}
				server, _, _, err := sshserver.NewServerConn(conn, config)
				if err == nil {
					_ = server.Close()
				}
				_ = conn.Close()
			}
		}()
		defer func() { _ = listener.Close(); <-done }()
		oldProtocol := request.Args["Protocol"]
		request.Args["Protocol"] = "ssh"
		defer func() { request.Args["Protocol"] = oldProtocol }()
		callbacks := 0
		require.NoError(t, request.ExecuteWithResults(contextargs.NewWithInput(t.Context(), listener.Addr().String()), nil, nil, func(event *output.InternalWrappedEvent) {
			callbacks++
			response := fmt.Sprint(event.InternalEvent["response"])
			var got []struct {
				HostKeys      []cryptoinventory.PublicKey `json:"host_keys"`
				NegotiatedKex []string                    `json:"negotiated_kex"`
				OfferedKex    []string                    `json:"offered_kex"`
				Versions      []struct {
					Version       string   `json:"version"`
					NegotiatedKex []string `json:"negotiated_kex"`
				} `json:"versions"`
			}
			require.NoError(t, json.Unmarshal([]byte(response), &got))
			require.Len(t, got, 1)
			require.Len(t, got[0].HostKeys, 2)
			algorithms := []string{}
			for _, publicKey := range got[0].HostKeys {
				algorithms = append(algorithms, publicKey.Algorithm)
				require.Equal(t, 256, publicKey.Bits)
				require.NotEmpty(t, publicKey.SHA256)
				require.NotEmpty(t, publicKey.SPKISHA256)
			}
			require.ElementsMatch(t, []string{"ssh-ed25519", "ecdsa-sha2-nistp256"}, algorithms)
			require.NotEmpty(t, got[0].NegotiatedKex)
			require.NotEmpty(t, got[0].OfferedKex)
			require.Len(t, got[0].Versions, 1)
			require.Equal(t, "SSH 2.0", got[0].Versions[0].Version)
			require.ElementsMatch(t, got[0].NegotiatedKex, got[0].Versions[0].NegotiatedKex)
			require.NotNil(t, event.OperatorsResult)
			require.True(t, event.OperatorsResult.Matched)
			require.Len(t, event.OperatorsResult.OutputExtracts, 1)
			require.JSONEq(t, response, event.OperatorsResult.OutputExtracts[0])
		}))
		require.Equal(t, 1, callbacks)
	})
}

func runInventoryProjection(t *testing.T, code string, input any) string {
	t.Helper()
	raw, err := json.Marshal(input)
	require.NoError(t, err)
	runtime := goja.New()
	require.NoError(t, runtime.Set("require", func(string) map[string]any {
		return map[string]any{"Probe": func(string, int, string) string { return string(raw) }}
	}))
	var response string
	require.NoError(t, runtime.Set("Export", func(value string) { response = value }))
	for name, value := range map[string]any{"Host": "example.test", "Port": 22, "Protocol": "auto", "ALPN": "", "MaxAttempts": 64, "BudgetSeconds": 15, "TimeoutSeconds": 2} {
		require.NoError(t, runtime.Set(name, value))
	}
	_, err = runtime.RunString(code)
	require.NoError(t, err)
	return response
}

func testInventoryCertificateDetails(t *testing.T, request *javascript.Request, suffix string) {
	t.Helper()
	protocol := map[string]string{"": "tls", "-quic": "quic", "-dtls": "dtls"}[suffix]
	leafCA, issuerCA := false, true
	leaf := cryptoinventory.Certificate{SHA256: "leaf-fingerprint", PublicKey: cryptoinventory.PublicKey{Algorithm: "EC"},
		CertificateMetadata: cryptoinventory.CertificateMetadata{SignatureAlgorithm: "SHA256-RSA", NotBefore: "2025-01-01T00:00:00Z", NotAfter: "2030-01-01T00:00:00Z", IsCA: &leafCA}}
	issuer := cryptoinventory.Certificate{SHA256: "issuer-fingerprint", PublicKey: cryptoinventory.PublicKey{Algorithm: "RSA"},
		CertificateMetadata: cryptoinventory.CertificateMetadata{SignatureAlgorithm: "SHA384-RSAPSS", IsCA: &issuerCA}}
	unknown := cryptoinventory.Certificate{SHA256: "unknown-fingerprint", PublicKey: cryptoinventory.PublicKey{OID: "1.2.3.4"}}
	first := cryptoinventory.Evidence{Protocol: protocol, Certificates: []cryptoinventory.Certificate{leaf, issuer, unknown}}
	report := cryptoinventory.Report{Evidence: []cryptoinventory.Evidence{
		first, first,
		{Protocol: protocol, Certificates: []cryptoinventory.Certificate{leaf, unknown}},
		// Same certificate can be the leaf in another observation. Local IDs are
		// scoped to each summary row and must never become output references.
		{Protocol: protocol, ServerName: "example.test", Certificates: []cryptoinventory.Certificate{issuer}},
	}}
	want, err := json.Marshal([]any{
		map[string]any{"sha256": leaf.SHA256, "public_key": leaf.PublicKey, "signature_algorithm": "SHA256-RSA", "not_before": leaf.NotBefore, "not_after": leaf.NotAfter, "is_ca": false},
		map[string]any{"sha256": issuer.SHA256, "public_key": issuer.PublicKey, "signature_algorithm": "SHA384-RSAPSS", "is_ca": true},
		map[string]any{"sha256": unknown.SHA256, "public_key": unknown.PublicKey},
		map[string]any{"protocol": protocol, "certificate_chains": [][]map[string]string{
			{{"sha256": leaf.SHA256, "role": "leaf"}, {"sha256": issuer.SHA256, "role": "ca"}, {"sha256": unknown.SHA256, "role": "chain"}},
			{{"sha256": leaf.SHA256, "role": "leaf"}, {"sha256": unknown.SHA256, "role": "chain"}},
			{{"sha256": issuer.SHA256, "role": "leaf"}},
		}},
	})
	require.NoError(t, err)
	for name, input := range map[string]any{"raw": report, "summary": report.Summary()} {
		t.Run(name, func(t *testing.T) {
			response := runInventoryProjection(t, request.Code, input)
			require.JSONEq(t, string(want), response)
			require.NotContains(t, response, `"id"`)
		})
	}
	// A missing ID must not shift the CA into the first (leaf) position.
	incomplete := report.Summary()
	incomplete.Evidence = incomplete.Evidence[:1]
	incomplete.Evidence[0].CertificateChains = []cryptoinventory.SummaryChain{{Certificates: []string{"missing", "c2"}}}
	response := runInventoryProjection(t, request.Code, incomplete)
	require.NotContains(t, response, "certificate_chains")
	require.Contains(t, response, issuer.SHA256)
}

func testTLSInventoryTemplate(t *testing.T, request *javascript.Request, config *tls.Config, rsaExchange bool) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = config
	server.StartTLS()
	defer server.Close()
	target := contextargs.NewWithInput(t.Context(), strings.TrimPrefix(server.URL, "https://"))
	var results []map[string]any
	callbacks := 0
	require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
		callbacks++
		response := fmt.Sprint(event.InternalEvent["response"])
		require.NoError(t, json.Unmarshal([]byte(response), &results))
		require.NotContains(t, response, "dns_names")
		require.NotContains(t, response, "TLS_RSA_WITH")
		require.NotContains(t, response, "TLS_ECDHE_RSA_WITH")
		require.NotNil(t, event.OperatorsResult)
		require.True(t, event.OperatorsResult.Matched)
		require.Len(t, event.OperatorsResult.OutputExtracts, 1, "one complete inventory array")
		require.JSONEq(t, response, event.OperatorsResult.OutputExtracts[0])
	}))
	require.Equal(t, 1, callbacks)
	require.Len(t, results, 2, "one certificate and one deduplicated exchange list")
	require.Len(t, results[0], 6)
	require.NotEmpty(t, results[0]["sha256"])
	require.NotEmpty(t, results[0]["public_key"])
	require.NotEmpty(t, results[0]["signature_algorithm"])
	for _, field := range []string{"not_before", "not_after"} {
		_, err := time.Parse(time.RFC3339, results[0][field].(string))
		require.NoError(t, err)
	}
	require.Len(t, results[1], 4)
	require.NotEmpty(t, results[1]["certificate_chains"])
	require.NotEmpty(t, results[1]["versions"])
	require.Equal(t, "tls", results[1]["protocol"])
	require.NotEmpty(t, results[1]["negotiated_kex"])
	if rsaExchange {
		require.Equal(t, []any{"RSA"}, results[1]["negotiated_kex"])
	} else {
		require.NotContains(t, results[1]["negotiated_kex"], "RSA", "RSA certificate/signature does not imply RSA key exchange")
	}
}

func testInventoryKeyExchange(t *testing.T, request *javascript.Request, suffix string) {
	protocols := map[string][]string{"": {"tls", "smtp", "imap", "pop3", "ftp", "ldap", "postgres"}, "-quic": {"quic"}, "-dtls": {"dtls"}, "-ikev2": {"ikev2"}}[suffix]
	for _, protocol := range protocols {
		t.Run(protocol, func(t *testing.T) {
			status, version, algorithm, field := "negotiated", "TLS 1.3", "X25519", "negotiated_kex"
			if protocol == "dtls" {
				version, algorithm = "DTLS 1.2", "ECDHE (curve unavailable)"
			}
			if protocol == "quic" {
				version = "v1"
			}
			if protocol == "ikev2" {
				status, version, algorithm, field = "key_exchange_received", "IKEv2", "ECP-256 (group 19)", "received_kex"
			}
			successful := cryptoinventory.Evidence{Protocol: protocol, Status: status, Version: version, KeyExchange: algorithm, Cipher: "TLS_AES_128_GCM_SHA256"}
			report := cryptoinventory.Report{Attempts: 8, Truncated: true, Evidence: []cryptoinventory.Evidence{
				successful, successful,
				{Protocol: protocol, Status: "certificate_received", Version: version, KeyExchange: "not-completed", Cipher: "TLS_RSA_WITH_AES_128_GCM_SHA256", Error: "handshake failed"},
				{Protocol: protocol, Status: "offered", KeyExchange: "unverified"},
				{Protocol: protocol, Status: "retry_required", KeyExchange: "suggested-only"},
			}}
			expected := []string{algorithm}
			if suffix == "" {
				// Successful RSA suites, not RSA signing certificates, establish RSA key exchange.
				report.Evidence = append(report.Evidence,
					cryptoinventory.Evidence{Protocol: protocol, Status: status, Version: "TLS 1.2", Cipher: "TLS_RSA_WITH_AES_128_GCM_SHA256"},
					cryptoinventory.Evidence{Protocol: protocol, Status: status, Version: "TLS 1.2", Cipher: "TLS_RSA_WITH_AES_256_GCM_SHA384"},
					cryptoinventory.Evidence{Protocol: protocol, Status: status, Version: "TLS 1.2", KeyExchange: "CurveID(0)", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
					cryptoinventory.Evidence{Protocol: protocol, Status: status, Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256"},
				)
				expected = append(expected, "RSA", "ECDHE (curve unavailable)")
			}
			for name, input := range map[string]any{"raw": report, "summary": report.Summary()} {
				t.Run(name, func(t *testing.T) {
					response := runInventoryProjection(t, request.Code, input)
					versions := []map[string]any{{"version": version, field: []string{algorithm}}}
					if suffix == "" {
						versions = append(versions, map[string]any{"version": "TLS 1.2", field: []string{"RSA", "ECDHE (curve unavailable)"}})
					}
					want, err := json.Marshal([]map[string]any{{"protocol": protocol, field: expected, "versions": versions}})
					require.NoError(t, err)
					require.JSONEq(t, string(want), response)
					matched, _ := request.Match(map[string]any{"response": response}, request.CompiledOperators.Matchers[0])
					require.True(t, matched)
					extracted := request.Extract(map[string]any{"response": response}, request.CompiledOperators.Extractors[0])
					require.Len(t, extracted, 1)
					for value := range extracted {
						require.JSONEq(t, response, value)
					}
				})
			}
			// Neither zero groups nor a suite without a key-exchange component imply support.
			if suffix != "-ikev2" {
				negative := cryptoinventory.Report{Evidence: []cryptoinventory.Evidence{
					{Protocol: protocol, Status: "negotiated", Version: "TLS 1.3", KeyExchange: "CurveID(0)", Cipher: "TLS_AES_128_GCM_SHA256"},
					{Protocol: protocol, Status: "certificate_received", Version: "TLS 1.2", KeyExchange: "X25519", Cipher: "TLS_RSA_WITH_AES_128_GCM_SHA256"},
				}}
				require.JSONEq(t, "[]", runInventoryProjection(t, request.Code, negative.Summary()))
			} else {
				report.Evidence = report.Evidence[2:]
				require.JSONEq(t, "[]", runInventoryProjection(t, request.Code, report.Summary()))
			}
		})
	}
}
