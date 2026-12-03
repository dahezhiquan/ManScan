package templates

import (
	"testing"

	"ManScan/pkg/model"
	"ManScan/pkg/model/types/stringslice"
	"ManScan/pkg/protocols/javascript"
	"ManScan/pkg/protocols/network"
)

func TestUDPTargetTemplateSelection(t *testing.T) {
	udp := &Template{Info: model.Info{Tags: stringslice.StringSlice{Value: []string{"detect", "udp"}}}, RequestsJavascript: []*javascript.Request{{}}, TotalRequests: 1}
	tcp := &Template{RequestsNetwork: []*network.Request{{}}, TotalRequests: 1}
	mixed := &Template{Info: model.Info{Tags: stringslice.StringSlice{Value: []string{"tcp", "udp"}}}, RequestsJavascript: []*javascript.Request{{}}, TotalRequests: 1}
	for _, tc := range []struct {
		tpl   *Template
		input string
		want  bool
	}{{udp, "udp://192.0.2.1:53", true}, {tcp, "udp://192.0.2.1:53", false}, {mixed, "udp://192.0.2.1:53", false}, {tcp, "192.0.2.1:53", true}} {
		if got := tc.tpl.SupportsTarget(tc.input); got != tc.want {
			t.Fatalf("support %s=%v", tc.input, got)
		}
		if !tc.want && tc.tpl.EstimatedRequestsForTarget(tc.input) != 0 {
			t.Fatal("incompatible request counted")
		}
	}
}
