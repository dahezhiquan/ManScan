package protocolstate

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"ManScan/pkg/types"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestResolvedIPExclusions(t *testing.T) {
	resolver := serveFallbackTestDNS(t, func(req *dns.Msg) *dns.Msg {
		reply := new(dns.Msg)
		reply.SetReply(req)
		for _, question := range req.Question {
			addFallbackTestAddress(reply, question, net.IPv4(127, 0, 0, 1))
		}
		return reply
	})
	emptyFile := filepath.Join(t.TempDir(), "resolv.conf")
	require.NoError(t, os.WriteFile(emptyFile, nil, 0600))
	t.Setenv("RESOLVERS_PATH", emptyFile)
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, resolver)
	}}
	t.Cleanup(func() { net.DefaultResolver = original })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, listener.Close()) })
	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	for _, tc := range []struct {
		name     string
		ignore   bool
		restrict bool
		denied   bool
	}{
		{name: "strict", denied: true},
		{name: "domain ignores excluded IP", ignore: true},
		{name: "local network restriction retained", ignore: true, restrict: true, denied: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := t.Name()
			options := &types.Options{ExecutionId: id, InternalResolversList: []string{resolver},
				ExcludeTargets:             []string{"127.0.0.1", "^denied[.]example[.]test$"},
				IgnoreResolvedIPExclusions: tc.ignore, RestrictLocalNetworkAccess: tc.restrict}
			require.NoError(t, Init(options))
			t.Cleanup(func() { Close(id) })
			dialer := GetDialersWithId(id)
			require.Equal(t, !tc.denied, IsHostAllowed(id, "allowed.example.test"))
			require.False(t, IsHostAllowed(id, "denied.example.test"))
			require.False(t, IsHostAllowed(id, "127.0.0.1"))
			policy, err := NewHostPolicy(options.ExcludeTargets, tc.ignore, tc.restrict)
			require.NoError(t, err)
			for _, dial := range []func(context.Context, string, string) (net.Conn, error){dialer.Fastdialer.Dial, policy.DialContext} {
				for _, host := range []string{"allowed.example.test", "127.0.0.1", "denied.example.test"} {
					ctx, cancel := context.WithTimeout(t.Context(), time.Second)
					conn, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
					cancel()
					if tc.denied || host != "allowed.example.test" {
						require.Error(t, err)
						require.Nil(t, conn)
					} else {
						require.NoError(t, err)
						require.NoError(t, conn.Close())
					}
				}
			}
			// Reusing an execution ID must rebuild cached policies when toggled.
			options.IgnoreResolvedIPExclusions = !tc.ignore
			require.NoError(t, Init(options))
			require.NotSame(t, dialer, GetDialersWithId(id))
			require.Equal(t, !options.RestrictLocalNetworkAccess && options.IgnoreResolvedIPExclusions,
				IsHostAllowed(id, "allowed.example.test"))
		})
	}
}

func TestResolvedIPPolicyIPv6AndMissingPolicy(t *testing.T) {
	for _, ignore := range []bool{false, true} {
		policy, err := NewHostPolicy([]string{"2001:db8::/32"}, ignore, false)
		require.NoError(t, err)
		dialers := &Dialers{NetworkPolicy: policy.Target, ResolvedIPPolicy: policy.Resolved}
		require.False(t, dialers.PolicyForAddress("2001:db8::1").Validate("2001:db8::1"))
		require.Equal(t, ignore, dialers.PolicyForAddress("example.test").Validate("2001:db8::1"))
	}
	require.False(t, isDialerHostAllowed(&Dialers{}, "example.test"))
}
