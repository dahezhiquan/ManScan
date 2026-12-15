package contextargs

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestUseNetworkPort verifies that only inputs without a port use the template default.
func TestUseNetworkPort(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		templatePort string
		excludePorts string
		wantInput    string
	}{
		{"empty template port", "https://example.test:8443/path", "", "", "https://example.test:8443/path"},
		{"both ports absent", "example.test", "", "", "example.test"},
		{"bare host default", "example.test", "22", "", "example.test:22"},
		{"HTTP default", "http://example.test", "22", "", "example.test:22"},
		{"HTTPS default", "https://example.test", "22", "", "example.test:22"},
		{"URL path is not a port", "https://example.test/path:8443?q=:80#443", "22", "", "example.test:22"},
		{"single label host", "scanner", "22", "", "scanner:22"},
		{"bare explicit HTTP port", "example.test:80", "22", "", "example.test:80"},
		{"bare explicit custom port", "example.test:2222", "22", "", "example.test:2222"},
		{"HTTP explicit default", "http://example.test:80", "22", "", "http://example.test:80"},
		{"HTTPS explicit default", "https://example.test:443", "22", "", "https://example.test:443"},
		{"HTTP explicit alternate", "http://example.test:8080", "22", "", "http://example.test:8080"},
		{"HTTPS explicit alternate", "https://example.test:8443/path?q=1#fragment", "443", "", "https://example.test:8443/path?q=1#fragment"},
		{"explicit DNS port", "http://example.test:53", "22", "", "http://example.test:53"},
		{"explicit custom port", "https://example.test:9090", "22", "", "https://example.test:9090"},
		{"scheme relative explicit port", "//example.test:8443/path", "22", "", "//example.test:8443/path"},
		{"exclude cannot override explicit port", "https://example.test:8443", "22", "9090,8443", "https://example.test:8443"},
		{"service exclude cannot override explicit port", "http://example.test:80", "22", "http", "http://example.test:80"},
		{"exclude cannot prevent default", "https://example.test", "22", "443", "example.test:22"},
		{"IPv4 explicit port", "https://192.0.2.1:8443", "22", "", "https://192.0.2.1:8443"},
		{"IPv4 default", "192.0.2.1", "22", "", "192.0.2.1:22"},
		{"IPv6 explicit port", "[2001:db8::1]:80", "22", "", "[2001:db8::1]:80"},
		{"IPv6 URL explicit port", "https://[2001:db8::1]:8443/path", "22", "", "https://[2001:db8::1]:8443/path"},
		{"IPv6 default", "[2001:db8::1]", "22", "", "[2001:db8::1]:22"},
		{"IPv6 URL default", "https://[2001:db8::1]/path", "22", "", "[2001:db8::1]:22"},
		{"UDP explicit port", "udp://example.test:4500", "500", "", "udp://example.test:4500"},
		{"UDP default", "udp://example.test", "500", "", "udp://example.test:500"},
		{"UDP IPv6 default", "udp://[2001:db8::1]", "500", "", "udp://[2001:db8::1]:500"},
		{"UDP both ports absent", "udp://example.test", "", "", "udp://example.test"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := NewWithInput(context.Background(), tt.input)
			require.NoError(t, ctx.UseNetworkPort(tt.templatePort, tt.excludePorts))
			require.Equal(t, tt.wantInput, ctx.MetaInput.Input)
		})
	}
}

func TestTemplateVariableOwnershipClearsOnDataWrites(t *testing.T) {
	ctx := New(context.Background())

	ctx.MergeTemplateVariables(map[string]interface{}{
		"token": "{{extracted_token}}",
	})
	require.Equal(t, map[string]interface{}{"token": "{{extracted_token}}"}, ctx.GetTemplateVariables())

	ctx.Set("token", "{{runtime_token}}")
	require.Empty(t, ctx.GetTemplateVariables())

	ctx.MergeTemplateVariables(map[string]interface{}{
		"token": "{{extracted_token}}",
	})
	ctx.Merge(map[string]interface{}{
		"token": "{{runtime_token}}",
	})
	require.Empty(t, ctx.GetTemplateVariables())
	require.Equal(t, map[string]interface{}{"token": "{{runtime_token}}"}, ctx.GetAll())
}

func TestTemplateVariableOwnershipIsCloned(t *testing.T) {
	ctx := New(context.Background())
	ctx.MergeTemplateVariables(map[string]interface{}{
		"token": "{{extracted_token}}",
	})

	cloned := ctx.Clone()
	require.Equal(t, map[string]interface{}{"token": "{{extracted_token}}"}, cloned.GetTemplateVariables())

	cloned.Set("token", "{{runtime_token}}")
	require.Empty(t, cloned.GetTemplateVariables())
	require.Equal(t, map[string]interface{}{"token": "{{extracted_token}}"}, ctx.GetTemplateVariables())
}

// TestUseNetworkPortIdempotent ensures repeated application is stable and does
// not keep mutating the input.
func TestUseNetworkPortIdempotent(t *testing.T) {
	ctx := NewWithInput(context.Background(), "example.com")
	for i := 0; i < 3; i++ {
		require.NoError(t, ctx.UseNetworkPort("22", ""))
		require.Equal(t, "example.com:22", ctx.MetaInput.Input)
	}

	// A preserved bare explicit port must stay stable too.
	ctx = NewWithInput(context.Background(), "example.com:80")
	for i := 0; i < 3; i++ {
		require.NoError(t, ctx.UseNetworkPort("22", ""))
		require.Equal(t, "example.com:80", ctx.MetaInput.Input)
	}
}
