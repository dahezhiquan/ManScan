package utils

import (
	"testing"

	"ManScan/pkg/protocols/common/contextargs"
)

func TestUDPResultFields(t *testing.T) {
	for _, input := range []string{"udp://192.0.2.1:53", "udp://[2001:db8::1]:53"} {
		for _, f := range []JsonFields{GetJsonFieldsFromURL(input), GetJsonFieldsFromMetaInput(&contextargs.MetaInput{Input: input})} {
			if f.Scheme != "udp" || f.Port != "53" || f.Ip == "" || f.URL != input {
				t.Fatalf("wrong fields: %+v", f)
			}
		}
	}
}
