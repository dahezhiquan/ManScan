package automaticscan

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ManScan/internal/tests/testutils"
	"ManScan/pkg/model"
	"ManScan/pkg/model/types/stringslice"
	"ManScan/pkg/operators"
	"ManScan/pkg/operators/matchers"
	"ManScan/pkg/output"
	"ManScan/pkg/protocols"
	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/protocols/javascript"
	"ManScan/pkg/templates"
	"ManScan/pkg/tmplexec"
	"ManScan/pkg/types"
	"github.com/projectdiscovery/gologger"
	"github.com/stretchr/testify/require"
)

func TestUDPDiscoveryEndpointRunsFingerprintAndFollowup(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var packets atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 128)
		for {
			n, addr, err := socket.ReadFrom(b)
			if err != nil {
				return
			}
			if string(b[:n]) == "manscan-udp-fixture" {
				packets.Add(1)
				if _, err := socket.WriteTo([]byte("fixture-response"), addr); err != nil {
					return
				}
			}
		}
	}()
	t.Cleanup(func() { _ = socket.Close(); <-done })
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = t.Name()
	options.Timeout = 2
	options.HeadlessTemplateThreads = 1
	options.HeadlessBulkSize = 1
	options.ScanStrategy = "host-spray"
	options.Logger = &gologger.Logger{}
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	info := model.Info{Name: "Fixture UDP service", Tags: stringslice.StringSlice{Value: []string{"udp", "detect", "fixture"}}}
	execOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "fixture-udp-detect", Info: info})
	execOptions.JsCompiler = templates.GetJsCompiler()
	execOptions.Verified = true
	execOptions.Logger = options.Logger
	execOptions.ResumeCfg = types.NewResumeCfg()
	t.Cleanup(execOptions.RateLimiter.Stop)
	request := &javascript.Request{Args: map[string]interface{}{"Host": "{{Host}}", "Port": "53,123"}, Code: "const n = require('nuclei/net'); const c = n.Open('udp', Host + ':' + Port); c.Send('manscan-udp-fixture'); const r = c.RecvString(128); c.Close(); r;", Operators: operators.Operators{Matchers: []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Part: "response", Words: []string{"fixture-response"}, Name: "fixture"}}}}
	executor, err := tmplexec.NewTemplateExecuter([]protocols.Request{request}, execOptions)
	require.NoError(t, err)
	require.NoError(t, executor.Compile())
	tpl := &templates.Template{ID: "fixture-udp-detect", Info: info, RequestsJavascript: []*javascript.Request{request}, Executer: executor, TotalRequests: executor.Requests()}
	var results []*output.ResultEvent
	execOptions.Output.(*testutils.MockOutputWriter).WriteCallback = func(r *output.ResultEvent) { results = append(results, r) }
	svc := &Service{opts: execOptions, techTemplates: []*templates.Template{tpl}, hasResults: &atomic.Bool{}, totalGate: newTotalGate(execOptions.Progress)}
	input := contextargs.NewWithInput(context.Background(), "udp://"+socket.LocalAddr().String()).MetaInput
	tags, count, portProbe := svc.getTagsUsingDetectionTemplates(input)
	require.Equal(t, 1, count)
	require.Contains(t, tags, "fixture")
	require.EqualValues(t, 1, packets.Load())
	require.Len(t, results, 1)
	require.Equal(t, "udp", results[0].Scheme)
	require.Equal(t, "127.0.0.1", results[0].IP)
	require.True(t, strings.HasSuffix(socket.LocalAddr().String(), ":"+results[0].Port))
	svc.executeMappedTemplates(mappedTarget{input: input, portProbe: portProbe, finalTemplates: []*templates.Template{tpl}})
	require.Eventually(t, func() bool { return packets.Load() == 2 }, time.Second, 10*time.Millisecond)
	require.Len(t, results, 2)
	_, cached := svc.getTagsUsingCachedWappalyzer(input)
	require.True(t, cached)
}
