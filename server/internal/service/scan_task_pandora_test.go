package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/scanruntime"
)

func TestNormalizeFilterPandora(t *testing.T) {
	for _, value := range []string{"null", "false", "true"} {
		var request dto.CreateScanTaskRequest
		if err := json.Unmarshal([]byte(`{"targets":["https://example.test"],"filter_pandora":`+value+`}`), &request); err != nil {
			t.Fatal(err)
		}
		plan, err := normalizeCreateTaskRequest(request)
		if err != nil || plan.Raw.FilterPandora != (value == "true") {
			t.Fatalf("filter_pandora=%s: plan=%+v, err=%v", value, plan, err)
		}
	}
	for _, request := range []dto.CreateScanTaskRequest{
		{Targets: []string{"https://example.test"}, FilterPandora: true, OfflineHTTP: true},
		{Targets: []string{"https://example.test"}, FilterPandora: true, DisableHTTPProbe: true},
	} {
		if _, err := normalizeCreateTaskRequest(request); err == nil || !strings.Contains(err.Error(), "filter_pandora") {
			t.Fatalf("expected conflicting probe options to fail, got %v", err)
		}
	}
}

func TestProbeFilterPandoraResponse(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		status   int
		enabled  bool
		filtered bool
	}{
		{"disabled", "404 page not found\n", 404, false, false},
		{"plain", "404 page not found\n", 404, true, true},
		{"whitespace", " \r\n404 page not found\t\n", 404, true, true},
		{"body regardless of status", "404 page not found", 200, true, true},
		{"different 404", "custom not found", 404, true, false},
		{"substring", "<html>404 page not found</html>", 404, true, false},
		{"empty", "", 404, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				if _, err := w.Write([]byte(tc.body)); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			request := dto.CreateScanTaskRequest{FilterPandora: tc.enabled, Timeout: 2}
			result, err := probeAssetDomainLiveness(context.Background(), request, []string{server.URL}, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(result.TargetResults) != 1 || result.TargetResults[0].PandoraFiltered != tc.filtered {
				t.Fatalf("unexpected probe result: %+v", result)
			}
			if tc.filtered {
				if len(result.Observations)+len(result.CheckedDomains)+len(result.Fingerprints)+len(result.FingerprintTargets)+len(result.UnresponsiveFingerprintTargets)+len(result.ServiceAssets) != 0 {
					t.Fatalf("filtered target leaked into downstream results: %+v", result)
				}
			} else if len(result.Observations) != 1 || len(result.FingerprintTargets) != 1 {
				t.Fatalf("ordinary response must retain downstream processing: %+v", result)
			}
		})
	}
}

func TestExecuteTaskPlanFilterPandora(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mixed      bool
		automatic  bool
		screenshot bool
	}{
		{name: "all filtered"},
		{name: "automatic", automatic: true},
		{name: "screenshot", screenshot: true},
		{name: "mixed targets", mixed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var filteredRequests atomic.Int64
			blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				filteredRequests.Add(1)
				http.NotFound(w, nil)
			}))
			defer blocked.Close()
			allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			}))
			defer allowed.Close()
			root := t.TempDir()
			scanner := filepath.Join(root, "scanner")
			t.Setenv("MANSCAN_SCANNER_BIN", scanner)
			if tc.mixed {
				if err := os.WriteFile(scanner, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			state, err := scanruntime.NewState(1, "test", "pandora", 1, filepath.Join(root, "runtime"))
			if err != nil {
				t.Fatal(err)
			}
			defer state.Close()
			repo := &assetDomainRepositoryStub{}
			svc := &scanTaskService{rootDir: root, assetDomainRepository: repo}
			request := dto.CreateScanTaskRequest{FilterPandora: true, AutomaticScan: tc.automatic, ScreenshotCapture: tc.screenshot, Timeout: 2}
			targets := []string{blocked.URL}
			if tc.mixed {
				request.PreflightFingerprint = new(false)
				targets = append(targets, allowed.URL)
			}
			plan := &normalizedTaskRequest{Raw: request, CollectedTargets: targets}
			for attempt := 0; attempt < 2; attempt++ {
				if err := svc.executeTaskPlan(plan, newScanTaskRuntime(state)); err != nil {
					t.Fatal(err)
				}
			}
			if filteredRequests.Load() != 1 {
				t.Fatalf("filtered target was requested again on resume: %d", filteredRequests.Load())
			}
			for _, observations := range repo.syncObservationValues {
				for _, observation := range observations {
					if observation.Domain != canonicalAssetDomainFromURL(allowed.URL) {
						t.Fatalf("filtered target reached asset storage: %+v", observation)
					}
				}
			}
			for _, domains := range repo.syncObservationCheckedDomains {
				for _, domain := range domains {
					if domain != canonicalAssetDomainFromURL(allowed.URL) {
						t.Fatalf("filtered target reached inactive updates: %s", domain)
					}
				}
			}
			targetsFile := filepath.Join(filepath.Dir(state.LogFilePath), "targets.txt")
			if tc.mixed {
				data, err := os.ReadFile(targetsFile)
				if err != nil || strings.TrimSpace(string(data)) != allowed.URL {
					t.Fatalf("main scan targets=%q, err=%v", data, err)
				}
			} else {
				if _, err := os.Stat(targetsFile); !os.IsNotExist(err) {
					t.Fatalf("all-filtered task created main scan targets: %v", err)
				}
				if len(repo.syncObservationValues) != 0 || state.SnapshotProgress().Templates != 0 {
					t.Fatal("all-filtered task must skip asset storage and all templates")
				}
			}
			found := false
			for _, event := range state.EventsSince(0, 200).Events {
				found = found || event.Type == "target_pandora_filtered"
			}
			if !found {
				t.Fatal("missing Pandora filter event")
			}
		})
	}
}

func TestPandoraCacheRequiresMatchingFilterConfiguration(t *testing.T) {
	target := "https://example.test"
	cache := &assetDomainPreflightCache{}
	cache.upsertProbeResults([]assetDomainProbeTargetResult{{Target: target}})
	request := dto.CreateScanTaskRequest{FilterPandora: true, PreflightFingerprint: new(false)}
	if _, pending := cache.splitCompletedTargets([]string{target}, request); len(pending) != 1 {
		t.Fatal("old unfiltered cache must be reprobed")
	}
	cache.upsertProbeResults([]assetDomainProbeTargetResult{{Target: target, PandoraFilterEnabled: true, PandoraFiltered: true}})
	completed, pending := cache.splitCompletedTargets([]string{target}, request)
	if len(pending) != 0 || len(completed.TargetResults) != 1 || !completed.TargetResults[0].PandoraFiltered {
		t.Fatal("filtered result must be reusable")
	}
	request.FilterPandora = false
	if _, pending := cache.splitCompletedTargets([]string{target}, request); len(pending) != 1 {
		t.Fatal("disabling the filter must invalidate filtered cache")
	}
}

func TestProbeFilterPandoraBeforeGlobalMatchersAfterRedirect(t *testing.T) {
	root := t.TempDir()
	templateDir := filepath.Join(root, "http", "global-matchers")
	if err := os.MkdirAll(templateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	template := `id: pandora-test
info:
  name: Pandora Test
  author: test
  severity: low
http:
  - global-matchers: true
    matchers:
      - type: word
        part: body
        words:
          - '404 page not found'
`
	if err := os.WriteFile(filepath.Join(templateDir, "pandora.yaml"), []byte(template), 0o600); err != nil {
		t.Fatal(err)
	}
	matchers, err := compileAssetDomainPreflightGlobalMatchers(root, dto.CreateScanTaskRequest{EnableGlobalMatchersTemplates: true})
	if err != nil || matchers == nil {
		t.Fatalf("load matchers: %v", err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/missing", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	for _, enabled := range []bool{false, true} {
		state, err := scanruntime.NewState(1, "test", "pandora", 1, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(state.Close)
		client, err := newAssetDomainWappalyzerHTTPClient(dto.CreateScanTaskRequest{Timeout: 2}, nil)
		if err != nil {
			t.Fatal(err)
		}
		result, err := probeAssetDomainTarget(context.Background(), client, nil, nil, server.URL, nil, state, matchers, nil, enabled)
		if err != nil || result.PandoraFiltered != enabled {
			t.Fatalf("unexpected redirected result: %+v, err=%v", result, err)
		}
		matched := false
		for _, event := range state.EventsSince(0, 100).Events {
			matched = matched || event.TemplateID == "pandora-test"
		}
		if matched == enabled {
			t.Fatalf("global matcher executed=%v with filter enabled=%v", matched, enabled)
		}
	}
}
