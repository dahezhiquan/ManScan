package contextargs

import (
	"context"
	"testing"
)

func TestUDPInputPreservesExplicitPorts(t *testing.T) {
	for _, input := range []string{"udp://192.0.2.1:53", "udp://192.0.2.1:80", "udp://[2001:db8::1]:443"} {
		c := NewWithInput(context.Background(), input)
		if err := c.UseNetworkPort("123", ""); err != nil {
			t.Fatal(err)
		}
		if c.Port() == "" || c.MetaInput.Port() != c.Port() || c.MetaInput.Address() != input {
			t.Fatalf("UDP address/port lost: %s", input)
		}
		if c.MetaInput.Input != input {
			t.Fatalf("port changed: %s", c.MetaInput.Input)
		}
	}
}
