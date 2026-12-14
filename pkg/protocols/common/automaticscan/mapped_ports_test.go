package automaticscan

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"ManScan/internal/tests/testutils"
	"ManScan/pkg/catalog/config"
	"ManScan/pkg/catalog/disk"
	"ManScan/pkg/catalog/loader"
	"ManScan/pkg/input/provider"
	"ManScan/pkg/output"
	"ManScan/pkg/protocols/common/assetdomainfingerprint"
	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/scan"
	"ManScan/pkg/templates"
	"ManScan/pkg/types"
	"github.com/projectdiscovery/gologger"
	"github.com/stretchr/testify/require"
)

type mappedPortProgress struct {
	requestEstimateProgress
	skipped atomic.Int64
	actual  atomic.Int64
	errors  atomic.Int64
}

func (p *mappedPortProgress) IncrementSkippedRequests(count int64)  { p.skipped.Add(count) }
func (p *mappedPortProgress) IncrementActualRequests()              { p.actual.Add(1) }
func (p *mappedPortProgress) IncrementErrorsBy(count int64)         { p.errors.Add(count) }
func (p *mappedPortProgress) IncrementFailedRequestsBy(count int64) { p.errors.Add(count) }

type mappedPortExecuter struct{ calls atomic.Int64 }

func (e *mappedPortExecuter) Compile() error { return nil }
func (e *mappedPortExecuter) Requests() int  { return 1 }
func (e *mappedPortExecuter) Execute(*scan.ScanContext) (bool, error) {
	e.calls.Add(1)
	return false, nil
}
func (e *mappedPortExecuter) ExecuteWithResults(*scan.ScanContext) ([]*output.ResultEvent, error) {
	e.calls.Add(1)
	return nil, nil
}

func TestAutomaticScanMappedTemplatesReuseFingerprintPortFailures(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("clustering_disabled=%t", disabled), func(t *testing.T) {
			root := t.TempDir()
			oldRoot, oldConfig := config.DefaultConfig.TemplatesDirectory, config.DefaultConfig.GetConfigDir()
			config.DefaultConfig.SetTemplatesDir(root)
			config.DefaultConfig.SetConfigDir(t.TempDir())
			t.Cleanup(func() {
				config.DefaultConfig.SetTemplatesDir(oldRoot)
				config.DefaultConfig.SetConfigDir(oldConfig)
			})

			// Allocate a local endpoint and close it so the fingerprint phase
			// observes connection refusal without contacting external assets.
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			address := listener.Addr().String()
			_, port, err := net.SplitHostPort(address)
			require.NoError(t, err)
			require.NoError(t, listener.Close())
			for _, fixture := range []struct{ id, tags string }{
				{"fixture-detect", "tech"},
				{"fixture-vuln-a", "daily"},
				{"fixture-vuln-b", "daily"},
			} {
				content := fmt.Sprintf(`id: %s
info:
  name: Fixture TCP service
  author: test
  severity: info
  tags: %s
tcp:
  - host: ["{{Hostname}}"]
    port: "%s"
    inputs:
      - data: "fixture"
    matchers:
      - type: word
        words: ["fixture"]
`, fixture.id, fixture.tags, port)
				require.NoError(t, os.WriteFile(filepath.Join(root, fixture.id+".yaml"), []byte(content), 0o600))
			}

			options := testutils.DefaultOptions.Copy()
			options.ExecutionId = t.Name()
			options.Templates = []string{root}
			options.DisableClustering = disabled
			options.TemplateLoadingConcurrency = 1
			options.HeadlessTemplateThreads = 1
			options.HeadlessBulkSize = 1
			options.Logger = &gologger.Logger{}
			testutils.Init(options)
			t.Cleanup(func() { testutils.Cleanup(options) })
			execOptions := testutils.NewMockExecuterOptions(options, nil)
			t.Cleanup(execOptions.RateLimiter.Stop)
			execOptions.Catalog = disk.NewCatalog(root)
			execOptions.Parser = templates.NewParser()
			execOptions.Logger = options.Logger
			execOptions.ResumeCfg = types.NewResumeCfg()
			progress := &mappedPortProgress{}
			execOptions.Progress = progress
			store, err := loader.New(loader.NewConfig(options, execOptions.Catalog, execOptions))
			require.NoError(t, err)
			input := &contextargs.MetaInput{Input: "https://127.0.0.1"}
			targets := provider.NewSimpleInputProviderWithUrls(options.ExecutionId, input.Input)
			loadOptions := Options{ExecuterOpts: execOptions, Store: store, Target: targets}
			tech, stats, err := loadTemplatesWithTagsWithStats(loadOptions, []string{root}, []string{"tech"}, true, false)
			require.NoError(t, err)
			service := &Service{
				opts: execOptions, target: targets, ServiceOpts: loadOptions,
				templateDirs: []string{root}, techTemplates: tech, techTemplateStats: stats,
				hasResults: &atomic.Bool{}, totalGate: newTotalGate(progress),
				fingerprintCache: assetdomainfingerprint.FromEntries([]assetdomainfingerprint.Entry{{Target: input.Input}}),
			}
			mapped := service.mapTarget(input)
			require.NotNil(t, mapped.portProbe)
			require.NotEmpty(t, mapped.finalTemplates)
			require.EqualValues(t, 3, progress.actual.Load())
			before := progress.skipped.Load()
			wantSkipped := getRequestCountForInput(mapped.finalTemplates, input.Input)
			require.Positive(t, wantSkipped)
			executer := &mappedPortExecuter{}
			for _, tpl := range mapped.finalTemplates {
				tpl.Executer = executer
			}

			// Even if the service becomes reachable later, this scan retains
			// its failed result without an expiry, as explicitly requested.
			listener, err = net.Listen("tcp", address)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, listener.Close()) })
			service.executeMappedTemplates(mapped)
			require.Zero(t, executer.calls.Load())
			require.Equal(t, before+wantSkipped, progress.skipped.Load())
			require.EqualValues(t, 3, progress.actual.Load())
			require.Zero(t, progress.errors.Load())
			require.NotEmpty(t, mapped.finalTemplates, "execution must preserve the estimate input")
			service.setMappedRequestTotal([]mappedTarget{mapped})
			require.Equal(t, before+wantSkipped+3, progress.total)
			require.Equal(t, getRequestCountForInput(stats.PreClusterTemplates, input.Input)+mapped.preClusterRequests+3, progress.preCluster)
			require.EqualValues(t, 2, mappedTemplateCount([]mappedTarget{mapped}))

			// A different scan with no inherited probe must execute normally.
			mapped.portProbe = nil
			service.executeMappedTemplates(mapped)
			require.EqualValues(t, len(mapped.finalTemplates), executer.calls.Load())
			require.Equal(t, before+wantSkipped, progress.skipped.Load())
		})
	}
}
