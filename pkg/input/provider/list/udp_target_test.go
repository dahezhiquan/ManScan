package list

import (
	"testing"

	"ManScan/pkg/protocols/common/contextargs"

	"github.com/projectdiscovery/hmap/store/hybrid"
)

func TestUDPInputExclusionsAndProtocolIdentity(t *testing.T) {
	m := NewExclusionMatcher([]string{"192.0.2.1:53", "2001:db8::/64"})
	for _, target := range []string{"udp://192.0.2.1:53", "udp://[2001:db8::1]:53"} {
		if _, ok := m.Match(target); !ok {
			t.Fatalf("not excluded: %s", target)
		}
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		t.Fatal(err)
	}
	p := &ListInputProvider{hostMap: hm, excludedHosts: make(map[string]string)}
	defer p.Close()
	p.Set("", "192.0.2.1:53")
	p.Set("", "udp://192.0.2.1:53")
	p.Set("", "udp://192.0.2.1:123")
	p.Del("", "192.0.2.1:53")
	got := []string{}
	p.Iterate(func(m *contextargs.MetaInput) bool { got = append(got, m.Input); return true })
	if len(got) != 1 || got[0] != "udp://192.0.2.1:123" {
		t.Fatalf("got=%v", got)
	}
}
