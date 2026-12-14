package automaticscan

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"ManScan/pkg/protocols"
	httpprotocol "ManScan/pkg/protocols/http"
	"ManScan/pkg/protocols/javascript"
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

func TestFingerprintPortProbeCachedFailures(t *testing.T) {
	var calls atomic.Int64
	p := &fingerprintPortProbe{enabled: true, input: "https://example.test", httpPort: "443", results: make(map[string]*fingerprintPortResult), service: &Service{opts: &protocols.ExecutorOptions{Options: &types.Options{Timeout: 1}}}}
	p.dial = func(_ context.Context, address string) (net.Conn, error) {
		calls.Add(1)
		if address == "example.test:22" {
			client, server := net.Pipe()
			require.NoError(t, server.Close())
			return client, nil
		}
		return nil, errors.New("closed")
	}
	require.False(t, p.isOpen("example.test:21"))
	require.False(t, p.isOpen("example.test:2121"))
	require.True(t, p.isOpen("example.test:22"))
	p.results["example.test:23"] = &fingerprintPortResult{}
	before := calls.Load()

	for _, tc := range []struct {
		name    string
		ports   string
		address string
		change  func(*templates.Template)
		want    bool
	}{
		{name: "closed", ports: "21", want: true},
		{name: "tls on closed TCP endpoint", ports: "21", address: "tls://{{Hostname}}", want: true},
		{name: "all closed", ports: "21,2121", want: true},
		{name: "one open", ports: "21,22"},
		{name: "one unknown", ports: "21,2021"},
		{name: "incomplete probe", ports: "23"},
		{name: "HTTP service", ports: "443"},
		{name: "dynamic port", ports: "{{port}}"},
		{name: "dynamic address", ports: "21", address: "{{other}}"},
		{name: "mixed HTTP", ports: "21", change: func(tpl *templates.Template) { tpl.RequestsHTTP = []*httpprotocol.Request{{}} }},
		{name: "mixed JavaScript", ports: "21", change: func(tpl *templates.Template) { tpl.RequestsJavascript = []*javascript.Request{{}} }},
		{name: "self contained", ports: "21", change: func(tpl *templates.Template) { tpl.SelfContained = true }},
		{name: "flow", ports: "21", change: func(tpl *templates.Template) { tpl.Flow = "tcp(1)" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address := tc.address
			if address == "" {
				address = "{{Hostname}}"
			}
			tpl := &templates.Template{RequestsNetwork: []*network.Request{{Port: tc.ports, Address: []string{address}}}}
			if tc.change != nil {
				tc.change(tpl)
			}
			require.Equal(t, tc.want, p.skipTemplateWithCachedFailures(tpl))
		})
	}
	require.Equal(t, before, calls.Load(), "mapped templates must not initiate port probes")

	tpl := &templates.Template{RequestsNetwork: []*network.Request{{Port: "21", Address: []string{"{{Hostname}}"}}}}
	fresh := &fingerprintPortProbe{enabled: true, input: p.input, httpPort: p.httpPort, results: make(map[string]*fingerprintPortResult)}
	require.False(t, fresh.skipTemplateWithCachedFailures(tpl), "a new scan must not inherit previous results")
	other := &fingerprintPortProbe{enabled: true, input: "https://other.example.test", httpPort: p.httpPort, results: p.results}
	require.False(t, other.skipTemplateWithCachedFailures(tpl), "another host must not match the cached endpoint")
	var missing *fingerprintPortProbe
	require.False(t, missing.skipTemplateWithCachedFailures(tpl))
}

func TestFingerprintPortProbeDoesNotSkipPendingFailure(t *testing.T) {
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	p := &fingerprintPortProbe{enabled: true, input: "https://example.test", httpPort: "443", results: make(map[string]*fingerprintPortResult), service: &Service{opts: &protocols.ExecutorOptions{Options: &types.Options{Timeout: 1}}}}
	p.dial = func(context.Context, string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
		}
		return nil, errors.New("closed")
	}
	go func() { defer close(done); p.isOpen("example.test:21") }()
	<-started
	tpl := &templates.Template{RequestsNetwork: []*network.Request{{Port: "21", Address: []string{"{{Hostname}}"}}}}
	skipped := p.skipTemplateWithCachedFailures(tpl)
	close(release)
	<-done
	require.False(t, skipped)
	require.True(t, p.skipTemplateWithCachedFailures(tpl))
	require.EqualValues(t, 3, calls.Load())
}
