package cryptoinventory

import (
	"context"
	"encoding/json"
	"testing"

	core "ManScan/pkg/cryptoinventory"
	"ManScan/pkg/protocols/common/protocolstate"
	"ManScan/pkg/types"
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
