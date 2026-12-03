package core

import (
	"context"
	"testing"

	"ManScan/pkg/model"
	"ManScan/pkg/model/types/stringslice"
	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/protocols/javascript"
	"ManScan/pkg/protocols/network"
	"ManScan/pkg/templates"
)

func TestUDPTargetRoutesOnlyCompatibleTemplates(t *testing.T) {
	e := newTestEngine()
	udpExec, tcpExec := &countingExecuter{}, &countingExecuter{}
	udp := &templates.Template{Info: model.Info{Tags: stringslice.StringSlice{Value: []string{"udp"}}}, RequestsJavascript: []*javascript.Request{{}}, TotalRequests: 1, Executer: udpExec}
	tcp := &templates.Template{RequestsNetwork: []*network.Request{{}}, TotalRequests: 1, Executer: tcpExec}
	input := &contextargs.MetaInput{Input: "udp://192.0.2.1:53"}
	for _, tpl := range []*templates.Template{tcp, udp} {
		if _, err := e.executeTemplateOnInput(context.Background(), tpl, input); err != nil {
			t.Fatal(err)
		}
	}
	if udpExec.count.Load() != 1 || tcpExec.count.Load() != 0 {
		t.Fatalf("udp=%d tcp=%d", udpExec.count.Load(), tcpExec.count.Load())
	}
	stats := targetExecutionStats{totalTargets: 1, udpTargets: 1, inputs: []targetCountInput{{input: input.Input}}}
	if got := getRequestCountForTargets([]*templates.Template{tcp, udp}, stats); got != 1 {
		t.Fatalf("requests=%d", got)
	}
	if got := countExecutableTemplates([]*templates.Template{tcp, udp}, stats); got != 1 {
		t.Fatalf("templates=%d", got)
	}
}
