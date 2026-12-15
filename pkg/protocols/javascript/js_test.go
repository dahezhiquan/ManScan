package javascript_test

import (
	"context"
	"fmt"
	"log"
	"testing"
	"time"

	"ManScan/internal/tests/testutils"
	"ManScan/pkg/catalog/config"
	"ManScan/pkg/catalog/disk"
	"ManScan/pkg/loader/workflow"
	"ManScan/pkg/output"
	"ManScan/pkg/progress"
	"ManScan/pkg/protocols"
	"ManScan/pkg/protocols/common/contextargs"
	javascript "ManScan/pkg/protocols/javascript"
	"ManScan/pkg/templates"
	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"
)

func TestExecuteWithResultsUsesExplicitOrTemplatePort(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	options.ExecutionId = "javascript-target-port-test"
	testutils.Init(options)
	t.Cleanup(func() { testutils.Cleanup(options) })
	opts := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "target-port-test"})
	opts.JsCompiler = templates.GetJsCompiler()
	opts.Verified = true
	request := &javascript.Request{
		Args: map[string]interface{}{"Port": "443"},
		Code: `Export(String(Port));`,
	}
	require.NoError(t, request.Compile(opts))
	for _, tc := range []struct{ input, port string }{
		{"https://example.test:8443/path", "8443"},
		{"http://example.test:80", "80"},
		{"example.test:8080", "8080"},
		{"https://example.test", "443"},
		{"example.test", "443"},
		{"udp://example.test:4500", "4500"},
		{"udp://example.test", "443"},
		{"https://[2001:db8::1]:8443/path", "8443"},
		{"udp://[2001:db8::1]", "443"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			target := contextargs.NewWithInput(t.Context(), tc.input)
			callbacks := 0
			require.NoError(t, request.ExecuteWithResults(target, nil, nil, func(event *output.InternalWrappedEvent) {
				callbacks++
				require.Equal(t, tc.port, fmt.Sprint(event.InternalEvent["response"]))
			}))
			require.Equal(t, 1, callbacks)
			require.Equal(t, tc.input, target.MetaInput.Input, "execution must not mutate the shared target")
		})
	}
}

var (
	testcases = []string{
		"testcases/ms-sql-detect.yaml",
		"testcases/redis-pass-brute.yaml",
		"testcases/ssh-server-fingerprint.yaml",
	}
	executerOpts *protocols.ExecutorOptions
)

func setup() {
	options := testutils.DefaultOptions
	testutils.Init(options)
	progressImpl, _ := progress.NewStatsTicker(0, false, false, false, 0)

	executerOpts = &protocols.ExecutorOptions{
		Output:       testutils.NewMockOutputWriter(options.OmitTemplate),
		Options:      options,
		Progress:     progressImpl,
		ProjectFile:  nil,
		IssuesClient: nil,
		Browser:      nil,
		Catalog:      disk.NewCatalog(config.DefaultConfig.TemplatesDirectory),
		RateLimiter:  ratelimit.New(context.Background(), uint(options.RateLimit), time.Second),
		Parser:       templates.NewParser(),
	}
	workflowLoader, err := workflow.NewLoader(executerOpts)
	if err != nil {
		log.Fatalf("Could not create workflow loader: %s\n", err)
	}
	executerOpts.WorkflowLoader = workflowLoader
}

func TestCompile(t *testing.T) {
	setup()
	for index, tpl := range testcases {
		// parse template
		template, err := templates.Parse(tpl, nil, executerOpts)
		require.Nilf(t, err, "failed to parse %v", tpl)

		// compile template
		err = template.Executer.Compile()
		require.Nilf(t, err, "failed to compile %v", tpl)

		switch index {
		case 0:
			// requests count should be 1
			require.Equal(t, 1, template.TotalRequests, "template : %v", tpl)
		case 1:
			// requests count should be 6 i.e 5 generator payloads + 1 precondition request
			require.Equal(t, 5+1, template.TotalRequests, "template : %v", tpl)
		case 2:
			// requests count should be 1
			require.Equal(t, 1, template.TotalRequests, "template : %v", tpl)
		}
	}
}

func TestExecuteWithResultsReturnsArgEvaluationErrorWithoutPanic(t *testing.T) {
	options := testutils.DefaultOptions
	tmplInfo := &testutils.TemplateInfo{ID: "execute-with-results-arg-evaluation-error"}

	testutils.Init(options)

	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	executorOptions := testutils.NewMockExecuterOptions(options, tmplInfo)
	executorOptions.JsCompiler = templates.GetJsCompiler()
	executorOptions.Verified = true

	request := &javascript.Request{
		Args: map[string]interface{}{
			"token": "{{base64()}}",
		},
		Code: `module.exports = { success: true, response: "ok" }`,
	}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")

	var err error
	require.NotPanics(t, func() {
		err = request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {
			t.Fatal("unexpected callback on argument evaluation failure")
		})
	})
	require.ErrorContains(t, err, `failed to evaluate expression "base64()"`)
}

func TestExecuteWithResultsRejectsUnverifiedTemplate(t *testing.T) {
	options := testutils.DefaultOptions.Copy()
	testutils.Init(options)
	t.Cleanup(func() {
		testutils.Cleanup(options)
	})

	executorOptions := testutils.NewMockExecuterOptions(options, &testutils.TemplateInfo{ID: "unverified-javascript"})
	executorOptions.JsCompiler = templates.GetJsCompiler()

	request := &javascript.Request{Code: `module.exports = { success: true, response: "unexpected" }`}
	require.NoError(t, request.Compile(executorOptions))

	target := contextargs.NewWithInput(context.Background(), "https://example.com:443")
	err := request.ExecuteWithResults(target, nil, nil, func(*output.InternalWrappedEvent) {
		t.Fatal("unexpected callback for unverified javascript template")
	})
	require.ErrorContains(t, err, "refusing to execute unverified javascript template")
}
