package javascript_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/internal/tests/testutils"
	"ManScan/pkg/cryptoinventory"
	"ManScan/pkg/output"
	"ManScan/pkg/progress"
	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/templates"
	"github.com/projectdiscovery/goja"
	"github.com/stretchr/testify/require"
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
				{"no-certificate", []cryptoinventory.Evidence{{Protocol: "ssh", HostKey: &cert.PublicKey}, {Protocol: "ikev2", KeyExchange: "group14"}}, 0},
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
					require.Len(t, got, tc.count)
					for _, item := range got {
						require.Len(t, item, 2)
						require.NotEmpty(t, item["sha256"])
						require.NotEmpty(t, item["public_key"])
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
		if suffix != "" {
			continue
		}
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.StartTLS()
		defer server.Close()
		target := contextargs.NewWithInput(t.Context(), strings.TrimPrefix(server.URL, "https://"))
		var certificates []map[string]any
		callbacks := 0
		require.NoError(t, tmpl.RequestsJavascript[0].ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
			callbacks++
			response := fmt.Sprint(event.InternalEvent["response"])
			require.NoError(t, json.Unmarshal([]byte(response), &certificates))
			require.NotContains(t, response, "dns_names")
			require.NotNil(t, event.OperatorsResult)
			require.True(t, event.OperatorsResult.Matched)
			require.Len(t, event.OperatorsResult.OutputExtracts, 1, "one complete certificate array")
			require.JSONEq(t, response, event.OperatorsResult.OutputExtracts[0])
		}))
		require.Equal(t, 1, callbacks)
		require.Len(t, certificates, 1)
		require.Len(t, certificates[0], 2)
		require.NotEmpty(t, certificates[0]["sha256"])
		require.NotEmpty(t, certificates[0]["public_key"])
		require.Greater(t, counter.attempts, 1, "enumeration is still accounted internally")
	}
}
