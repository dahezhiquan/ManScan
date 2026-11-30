package automaticscan

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"ManScan/pkg/protocols"
	"ManScan/pkg/protocols/network"
	"ManScan/pkg/templates"
	"ManScan/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestFingerprintPortProbeSharesFailuresAcrossTemplates(t *testing.T) {
	var calls atomic.Int64
	p := &fingerprintPortProbe{enabled: true, input: "https://example.test", httpPort: "443", results: make(map[string]*fingerprintPortResult), service: &Service{opts: &protocols.ExecutorOptions{Options: &types.Options{Timeout: 1}}}}
	p.dial = func(_ context.Context, address string) (net.Conn, error) {
		require.Equal(t, "example.test:21", address)
		calls.Add(1)
		return nil, errors.New("closed")
	}
	tpl := &templates.Template{RequestsNetwork: []*network.Request{{Port: "21", Address: []string{"{{Hostname}}"}}}}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); require.True(t, p.skipTemplate(tpl)) }()
	}
	wg.Wait()
	require.EqualValues(t, 3, calls.Load())
}

func TestFingerprintPortProbePreservesUnknownAndHTTP(t *testing.T) {
	p := &fingerprintPortProbe{enabled: true, input: "https://example.test", httpPort: "443", results: make(map[string]*fingerprintPortResult), service: &Service{opts: &protocols.ExecutorOptions{Options: &types.Options{Timeout: 1}}}}
	p.dial = func(context.Context, string) (net.Conn, error) { t.Fatal("unexpected probe"); return nil, nil }
	for _, req := range []*network.Request{
		{Port: "443", Address: []string{"{{Hostname}}"}},
		{Port: "{{port}}", Address: []string{"{{Hostname}}"}},
		{Port: "21", Address: []string{"{{other}}"}},
	} {
		require.False(t, p.skipTemplate(&templates.Template{RequestsNetwork: []*network.Request{req}}))
	}
}

func TestFingerprintPortProbeKeepsTemplateWhenOnePortIsOpen(t *testing.T) {
	var calls atomic.Int64
	p := &fingerprintPortProbe{enabled: true, input: "https://example.test", httpPort: "443", results: make(map[string]*fingerprintPortResult), service: &Service{opts: &protocols.ExecutorOptions{Options: &types.Options{Timeout: 1}}}}
	p.dial = func(_ context.Context, address string) (net.Conn, error) {
		calls.Add(1)
		if address == "example.test:22" {
			client, server := net.Pipe()
			_ = server.Close()
			return client, nil
		}
		return nil, errors.New("closed")
	}
	tpl := &templates.Template{RequestsNetwork: []*network.Request{{Port: "21,22", Address: []string{"{{Hostname}}"}}}}
	require.False(t, p.skipTemplate(tpl))
	require.GreaterOrEqual(t, calls.Load(), int64(1))
	require.LessOrEqual(t, calls.Load(), int64(4))
}
