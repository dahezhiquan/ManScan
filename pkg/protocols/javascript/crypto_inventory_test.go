package javascript_test

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/internal/tests/testutils"
	"ManScan/pkg/cryptoinventory"
	"ManScan/pkg/output"
	"ManScan/pkg/progress"
	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/templates"
	"github.com/stretchr/testify/require"
)

type inventoryProgress struct {
	progress.Progress
	attempts int
}

func (p *inventoryProgress) IncrementActualRequests() { p.attempts++ }

func TestCryptoInventoryTemplates(t *testing.T) {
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
	folder := "testcases"
	for _, suffix := range []string{"", "-quic", "-dtls", "-ikev2"} {
		path := filepath.Join(folder, "legacy-asymmetric-crypto-inventory"+suffix+".yaml")
		tmpl, err := templates.Parse(path, nil, opts)
		require.NoError(t, err)
		require.NotNil(t, tmpl)
		require.Equal(t, suffix != "", tmpl.SupportsUDP())
		if suffix != "" {
			continue
		}
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.StartTLS()
		defer server.Close()
		target := contextargs.NewWithInput(t.Context(), strings.TrimPrefix(server.URL, "https://"))
		var report cryptoinventory.SummaryReport
		require.NoError(t, tmpl.RequestsJavascript[0].ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
			response := fmt.Sprint(event.InternalEvent["response"])
			require.NoError(t, json.Unmarshal([]byte(response), &report))
			require.NotContains(t, response, "dns_names")
			require.NotNil(t, event.OperatorsResult)
			require.True(t, event.OperatorsResult.Matched)
			require.Len(t, event.OperatorsResult.OutputExtracts, 2, "one metadata row and one protocol summary")
		}))
		require.True(t, report.Observed)
		require.Len(t, report.Evidence, 1)
		require.Len(t, report.Evidence[0].Certificates, 1)
		require.Len(t, report.Evidence[0].CertificateChains, 1)
		require.NotEmpty(t, report.Evidence[0].Exchanges)
		require.Greater(t, report.Attempts, 1)
		require.Equal(t, report.Attempts, counter.attempts)
	}
}
