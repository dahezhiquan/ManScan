package service

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"github.com/stretchr/testify/require"
)

func TestBlockResolvedIPsConfiguration(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		request := dto.CreateScanTaskRequest{BlockResolvedIPs: enabled}
		flag := "-ignore-resolved-ip-exclusions=true"
		if enabled {
			flag = "-ignore-resolved-ip-exclusions=false"
		}
		require.Contains(t, buildScanCLIArgs(request, t.TempDir(), "targets.txt", "", ""), flag)
		require.Contains(t, buildAssetDomainFingerprintTemplateCLIArgs(request, t.TempDir(), "targets.txt"), flag)
		plan, err := normalizedTaskRequestFromTask(&entity.ScanTask{
			Name: "example", Targets: `["example.test"]`, BlockResolvedIPs: enabled,
		})
		require.NoError(t, err)
		require.Equal(t, enabled, plan.Raw.BlockResolvedIPs)
		payload, err := json.Marshal(plan.Raw)
		require.NoError(t, err)
		var decoded dto.CreateScanTaskRequest
		require.NoError(t, json.Unmarshal(payload, &decoded))
		require.Equal(t, enabled, decoded.BlockResolvedIPs)
	}
	var omitted dto.CreateScanTaskRequest
	require.NoError(t, json.Unmarshal([]byte(`{"targets":["example.test"]}`), &omitted))
	require.False(t, omitted.BlockResolvedIPs)
}

func TestPreflightKeepsLiteralIPExclusions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer tlsServer.Close()
	for _, enabled := range []bool{false, true} {
		client, err := newAssetDomainWappalyzerHTTPClient(dto.CreateScanTaskRequest{
			BlockResolvedIPs: enabled, ExcludeTargets: []string{"127.0.0.1"}, Timeout: 1,
		}, nil)
		require.NoError(t, err)
		defer client.HTTPClient.CloseIdleConnections()
		defer client.HTTPClient2.CloseIdleConnections()
		for _, target := range []string{server.URL, tlsServer.URL} {
			_, err = doAssetDomainWappalyzerRequest(t.Context(), client, nil, target, nil)
			require.Error(t, err)
		}
	}
}

func TestPreflightProxyKeepsTargetExclusions(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer proxy.Close()
	for _, enabled := range []bool{false, true} {
		client, err := newAssetDomainWappalyzerHTTPClient(dto.CreateScanTaskRequest{
			BlockResolvedIPs: enabled, ExcludeTargets: []string{"192.0.2.10", "denied.example.test"},
			Proxy: []string{proxy.URL}, Timeout: 1,
		}, nil)
		require.NoError(t, err)
		defer client.HTTPClient.CloseIdleConnections()
		defer client.HTTPClient2.CloseIdleConnections()
		for _, target := range []string{"http://192.0.2.10", "http://denied.example.test"} {
			_, err = doAssetDomainWappalyzerRequest(t.Context(), client, nil, target, nil)
			require.Error(t, err)
		}
		require.Zero(t, requests.Load())
	}
	// With resolved-IP exclusions disabled, the proxy can resolve the target;
	// the local machine need not be able to resolve a proxy-only domain.
	client, err := newAssetDomainWappalyzerHTTPClient(dto.CreateScanTaskRequest{
		Proxy: []string{proxy.URL}, Timeout: 1,
	}, nil)
	require.NoError(t, err)
	defer client.HTTPClient.CloseIdleConnections()
	defer client.HTTPClient2.CloseIdleConnections()
	_, err = doAssetDomainWappalyzerRequest(t.Context(), client, nil, "http://allowed.example.test", nil)
	require.NoError(t, err)
	require.Positive(t, requests.Load())
}
