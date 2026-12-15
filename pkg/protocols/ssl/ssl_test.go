package ssl

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"ManScan/internal/tests/testutils"
	"ManScan/pkg/model"
	"ManScan/pkg/model/types/severity"
	"ManScan/pkg/operators/extractors"
	"ManScan/pkg/output"
	"ManScan/pkg/protocols/common/contextargs"
)

func TestSSLProtocol(t *testing.T) {
	options := testutils.DefaultOptions

	testutils.Init(options)
	templateID := "testing-ssl"
	request := &Request{
		ID:      "duration-ssl",
		Address: "{{Hostname}}",
	}
	executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
		ID:   templateID,
		Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Low}, Name: "test"},
	})
	executerOpts.IsMultiProtocol = true
	err := request.Compile(executerOpts)
	require.Nil(t, err, "could not compile ssl request")
	require.Equal(t, "duration-ssl", request.GetID())

	var gotEvent output.InternalEvent
	ctxArgs := contextargs.NewWithInput(context.Background(), "scanme.sh:443")
	err = request.ExecuteWithResults(ctxArgs, nil, nil, func(event *output.InternalWrappedEvent) {
		gotEvent = event.InternalEvent
	})
	require.Nil(t, err, "could not run ssl request")
	require.NotEmpty(t, gotEvent, "could not get event items")
	requireDurationField(t, gotEvent, "duration")
	extractor := &extractors.Extractor{
		Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.DSLExtractor},
		DSL:  []string{"duration"},
	}
	require.NoError(t, extractor.CompileExtractors())
	require.NotEmpty(t, request.Extract(gotEvent, extractor))

	values := executerOpts.GetTemplateCtx(ctxArgs.MetaInput).GetAll()
	require.Equal(t, gotEvent["duration"], values["duration-ssl_duration"])
}

func TestSSLProtocolCertificatePublicKey(t *testing.T) {
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	issuer := &x509.Certificate{SerialNumber: big.NewInt(1)}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	options := testutils.DefaultOptions
	testutils.Init(options)

	for _, tt := range []struct {
		key       crypto.Signer
		algorithm string
		oid       string
		curve     string
	}{
		{issuerKey, "RSA", "1.2.840.113549.1.1.1", ""},
		{ecKey, "EC", "1.2.840.10045.2.1", "P-256"},
		{edKey, "Ed25519", "1.3.101.112", ""},
	} {
		t.Run(tt.algorithm, func(t *testing.T) {
			leaf := &x509.Certificate{
				SerialNumber: big.NewInt(2),
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}
			der, err := x509.CreateCertificate(rand.Reader, leaf, issuer, tt.key.Public(), issuerKey)
			require.NoError(t, err)
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			defer server.Close()
			server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: tt.key}}}
			server.StartTLS()

			request := &Request{ID: "cert", Address: "{{Hostname}}"}
			executerOpts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{
				ID: "testing-cert-public-key", Info: model.Info{Name: "certificate public key"},
			})
			executerOpts.IsMultiProtocol = true
			require.NoError(t, request.Compile(executerOpts))
			ctx := contextargs.NewWithInput(context.Background(), server.Listener.Addr().String())
			var event output.InternalEvent
			require.NoError(t, request.ExecuteWithResults(ctx, nil, nil, func(result *output.InternalWrappedEvent) {
				event = result.InternalEvent
			}))
			require.Equal(t, tt.algorithm, event["public_key_algorithm"])
			require.Equal(t, tt.algorithm, executerOpts.GetTemplateCtx(ctx.MetaInput).GetAll()["cert_public_key_algorithm"])
			require.NotContains(t, event, "certificate")
			var response map[string]any
			require.NoError(t, json.Unmarshal([]byte(event["response"].(string)), &response))
			require.Equal(t, tt.algorithm, response["public_key_algorithm"])
			require.Equal(t, tt.oid, response["public_key_oid"])
			require.NotContains(t, response, "certificate")
			if tt.curve != "" {
				require.Equal(t, tt.curve, response["public_key_curve"])
			} else {
				require.NotContains(t, response, "public_key_curve")
			}
		})
	}
}

func requireDurationField(t *testing.T, event output.InternalEvent, key string) {
	t.Helper()

	value, ok := event[key].(float64)
	require.Truef(t, ok, "expected %s to be a float64 duration", key)
	// Local mocks can finish within one timer tick (esp. on Windows), so 0s is valid.
	require.GreaterOrEqual(t, value, float64(0))
	require.Less(t, value, float64(60))
}
