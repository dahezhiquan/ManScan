package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/scanruntime"
	"ManScan/server/internal/repository"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestInterleaveAssetDomainProbeTargetsByHost(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "round robins repeated hosts and preserves per-host order",
			input:    []string{"10.0.0.1:22", "10.0.0.1:80", "10.0.0.2:22", "10.0.0.2:443", "10.0.0.1:443"},
			expected: []string{"10.0.0.1:22", "10.0.0.2:22", "10.0.0.1:80", "10.0.0.2:443", "10.0.0.1:443"},
		},
		{
			name:     "normalizes URL host and host casing",
			input:    []string{"https://Example.com:443/a", "example.com:22", "other.example:80"},
			expected: []string{"https://Example.com:443/a", "other.example:80", "example.com:22"},
		},
		{
			name:     "keeps unique hosts in input order",
			input:    []string{"one.example:80", "two.example:80", "three.example:80"},
			expected: []string{"one.example:80", "two.example:80", "three.example:80"},
		},
		{
			name:     "groups IPv6 endpoints by address",
			input:    []string{"[2001:db8::1]:22", "[2001:db8::1]:443", "[2001:db8::2]:80"},
			expected: []string{"[2001:db8::1]:22", "[2001:db8::2]:80", "[2001:db8::1]:443"},
		},
		{
			name:     "empty input",
			input:    nil,
			expected: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := interleaveAssetDomainProbeTargets(test.input); !reflect.DeepEqual(got, test.expected) {
				t.Fatalf("interleaveAssetDomainProbeTargets() = %v, want %v", got, test.expected)
			}
		})
	}
}

func TestAssetDomainProbeTransportAppliesRateLimitAndUserAgent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	limiter := ratelimit.New(ctx, 1, 100*time.Millisecond)
	defer limiter.Stop()
	var sentAt []time.Time
	transport := assetDomainProbeStatusTransport{
		base: assetDomainProbeRoundTripper(func(req *http.Request) (*http.Response, error) {
			if got := req.Header.Get("User-Agent"); got != "Task-Agent/1.0" {
				t.Errorf("User-Agent = %q", got)
			}
			sentAt = append(sentAt, time.Now())
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
		}),
		limiter:   limiter,
		userAgent: "Task-Agent/1.0",
	}
	for range 2 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.test", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("User-Agent", "Random-Agent/1.0")
		if _, err := transport.RoundTrip(req); err != nil {
			t.Fatal(err)
		}
	}
	if len(sentAt) != 2 || sentAt[1].Sub(sentAt[0]) < 60*time.Millisecond {
		t.Fatalf("request times = %v, expected rate-limited second request", sentAt)
	}
	cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(req); !errors.Is(err, context.Canceled) || len(sentAt) != 2 {
		t.Fatalf("cancelled request error = %v, sent count = %d", err, len(sentAt))
	}
}

func TestAssetDomainProbeUsesTaskUserAgent(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if got := req.Header.Get("User-Agent"); got != "Task-Agent/2.0" {
			t.Errorf("User-Agent = %q", got)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	request := dto.CreateScanTaskRequest{CustomHeaders: []string{"X-Test: one", "user-agent: Task-Agent/1.0", "User-Agent: Task-Agent/2.0"}}
	client, err := newAssetDomainWappalyzerHTTPClient(request, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := doAssetDomainWappalyzerRequest(context.Background(), client, nil, server.URL, nil); err != nil {
		t.Fatal(err)
	}
	if got := assetDomainProbeUserAgent([]string{"User-Agent: good", "User-Agent: bad\r\nX-Test: injected"}); got != "good" {
		t.Fatalf("selected User-Agent = %q", got)
	}
}

func TestAssetDomainProbeRateLimitDefaultsAndBounds(t *testing.T) {
	t.Parallel()
	if got := assetDomainProbeRateLimit(0); got != 500 {
		t.Fatalf("default rate limit = %d", got)
	}
	if got := assetDomainProbeRateLimit(int(^uint32(0)) + 1); uint64(got) != uint64(^uint32(0)) {
		t.Fatalf("bounded rate limit = %d", got)
	}
	if got := assetDomainProbeRateLimitDuration(0); got != time.Second {
		t.Fatalf("default rate limit duration = %s", got)
	}
	if got := assetDomainProbeRateLimitDuration(int64(^uint64(0) >> 1)); got != time.Duration(1<<63-1).Truncate(time.Millisecond) {
		t.Fatalf("bounded rate limit duration = %s", got)
	}
}

func TestAssetDomainResponseTitleDecodesLegacyCharsets(t *testing.T) {
	t.Parallel()

	gbkTitle := "404 - 找不到文件或目录。"
	gbkBytes, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(gbkTitle))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		contentType string
		body        []byte
		want        string
	}{
		{
			name:        "gb2312 meta declaration",
			contentType: "text/html",
			body:        []byte(fmt.Sprintf(`<html><head><meta http-equiv="Content-Type" content="text/html; charset=gb2312"><title>%s</title></head></html>`, gbkBytes)),
			want:        gbkTitle,
		},
		{
			name:        "gbk response header",
			contentType: "text/html; charset=gbk",
			body:        []byte(fmt.Sprintf(`<title>%s</title>`, gbkBytes)),
			want:        gbkTitle,
		},
		{
			name:        "valid utf8 with incorrect charset declaration",
			contentType: "text/html; charset=gb2312",
			body:        []byte(`<title>正常标题 &amp; 服务</title>`),
			want:        "正常标题 & 服务",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			response := &assetDomainProbeHTTPResponse{
				Headers: http.Header{"Content-Type": {test.contentType}},
				Data:    test.body,
			}
			if got := assetDomainResponseTitle(response); got != test.want {
				t.Fatalf("title = %q, want %q", got, test.want)
			}
		})
	}
}

type assetDomainProbeRoundTripper func(*http.Request) (*http.Response, error)

func (roundTrip assetDomainProbeRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(req)
}

func TestAssetDomainProbeDefaultPortHostAllowsRedirect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		targetURL      string
		wantHost       string
		redirectScheme string
	}{
		{name: "https 443", targetURL: "https://example.test:443/start", wantHost: "example.test", redirectScheme: "http"},
		{name: "http 80", targetURL: "http://example.test:80/start", wantHost: "example.test", redirectScheme: "https"},
		{name: "https ipv6 443", targetURL: "https://[::1]:443/start", wantHost: "[::1]", redirectScheme: "http"},
		{name: "https custom port", targetURL: "https://example.test:8443/start", wantHost: "example.test:8443", redirectScheme: "https"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			options := retryablehttp.DefaultOptionsSingle
			options.RetryMax = 0
			client := retryablehttp.NewClient(options)
			client.HTTPClient.Transport = assetDomainProbeStatusTransport{base: assetDomainProbeRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.URL.Path == "/final" {
					if req.URL.Host != tc.wantHost {
						return nil, fmt.Errorf("redirect host = %q, want %q", req.URL.Host, tc.wantHost)
					}
					return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: make(http.Header), Body: http.NoBody, Request: req}, nil
				}
				if req.Host != tc.wantHost {
					return nil, fmt.Errorf("request Host = %q, want %q", req.Host, tc.wantHost)
				}
				return &http.Response{
					StatusCode: http.StatusFound,
					Status:     "302 Found",
					Header:     http.Header{"Location": {tc.redirectScheme + "://" + req.Host + "/final"}},
					Body:       http.NoBody,
					Request:    req,
				}, nil
			})}

			response, err := doAssetDomainWappalyzerRequest(context.Background(), client, nil, tc.targetURL, nil)
			if err != nil {
				t.Fatalf("doAssetDomainWappalyzerRequest() error = %v", err)
			}
			if response.StatusCode != http.StatusOK || response.FirstStatusCode != http.StatusFound {
				t.Fatalf("response status = %d, first status = %d; want 200 after 302", response.StatusCode, response.FirstStatusCode)
			}
		})
	}
}

func TestCanonicalAssetDomainFromURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		url  string
		want string
	}{
		{
			name: "https default port",
			url:  "https://App.Example.com/login",
			want: "app.example.com:443",
		},
		{
			name: "http default port",
			url:  "http://app.example.com",
			want: "app.example.com:80",
		},
		{
			name: "explicit port",
			url:  "https://app.example.com:8443/path",
			want: "app.example.com:8443",
		},
		{
			name: "ip with explicit port",
			url:  "http://10.10.11.65:8889/",
			want: "10.10.11.65:8889",
		},
		{
			name: "ip with default https port",
			url:  "https://10.10.11.65/",
			want: "10.10.11.65:443",
		},
		{
			name: "invalid port",
			url:  "https://app.example.com:99999",
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := canonicalAssetDomainFromURL(tc.url); got != tc.want {
				t.Fatalf("canonicalAssetDomainFromURL(%q) = %q, want %q", tc.url, got, tc.want)
			}
		})
	}
}

func TestProbeAssetDomainLivenessUsesHTTPXProbe(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	target := "http://localhost:" + parsed.Port()

	result, err := probeAssetDomainLiveness(context.Background(), dto.CreateScanTaskRequest{
		ProbeConcurrency: 2,
		Timeout:          3,
	}, []string{target, target, "http://192.0.2.10"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("probeAssetDomainLiveness() error = %v", err)
	}

	want := "localhost:" + parsed.Port()
	if len(result.Observations) != 1 || result.Observations[0].Domain != want {
		t.Fatalf("Observations = %v, want domain %s", result.Observations, want)
	}
	if len(result.CheckedDomains) != 2 {
		t.Fatalf("CheckedDomains = %v, want localhost and 192.0.2.10", result.CheckedDomains)
	}
}

func TestAssetDomainPreflightGlobalMatchersDetectExtractorOnlyResult(t *testing.T) {
	templateDir := t.TempDir()
	globalMatcherDir := filepath.Join(templateDir, "http", "global-matchers")
	if err := os.MkdirAll(globalMatcherDir, 0o755); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	templatePath := filepath.Join(globalMatcherDir, "email.yaml")
	template := `id: preflight-email-exposure
info:
  name: Preflight Email Exposure
  author: test
  severity: high
  tags: exposure,pii
http:
  - global-matchers: true
    extractors:
      - type: regex
        name: email
        part: body
        regex:
          - '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
`
	if err := os.WriteFile(templatePath, []byte(template), 0o644); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	globalMatchers, err := compileAssetDomainPreflightGlobalMatchers(templateDir, dto.CreateScanTaskRequest{
		EnableGlobalMatchersTemplates: true,
	})
	if err != nil {
		t.Fatalf("compileAssetDomainPreflightGlobalMatchers() error = %v", err)
	}
	if globalMatchers == nil {
		t.Fatal("compileAssetDomainPreflightGlobalMatchers() = nil, want compiled matcher storage")
	}

	state, err := scanruntime.NewState(1, "test", "test", 1, t.TempDir())
	if err != nil {
		t.Fatalf("scanruntime.NewState() error = %v", err)
	}
	defer state.Close()

	resp := &assetDomainProbeHTTPResponse{
		Input:      "http://example.test/",
		StatusCode: http.StatusOK,
		Headers: map[string][]string{
			"Content-Type": {"text/html"},
		},
		Data:    []byte(`<html><body>contact support@example.test</body></html>`),
		Raw:     "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><body>contact support@example.test</body></html>",
		Request: "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n",
	}
	runAssetDomainPreflightGlobalMatchers(state, globalMatchers, nil, "example.test", "http://example.test/", "example.test:80", resp)

	page := state.EventsSince(0, 20)
	if len(page.Events) != 1 {
		t.Fatalf("Events = %+v, want one global matcher result", page.Events)
	}
	event := page.Events[0]
	if event.Level != "match" || event.TemplateID != "preflight-email-exposure" || event.Severity != "high" {
		t.Fatalf("Event = %+v, want high severity preflight-email-exposure match", event)
	}
	if !strings.Contains(event.Message, "support@example.test") {
		t.Fatalf("Event message = %q, want extracted email", event.Message)
	}
}

func TestAssetDomainPreflightGlobalMatchersDisabled(t *testing.T) {
	globalMatchers, err := compileAssetDomainPreflightGlobalMatchers(t.TempDir(), dto.CreateScanTaskRequest{})
	if err != nil {
		t.Fatalf("compileAssetDomainPreflightGlobalMatchers() error = %v", err)
	}
	if globalMatchers != nil {
		t.Fatalf("compileAssetDomainPreflightGlobalMatchers() = %+v, want nil when disabled", globalMatchers)
	}
}

func TestProbeAssetDomainLivenessKeepsNonHTTPFingerprintTargetsForHTTPDown(t *testing.T) {
	t.Parallel()

	target := "192.0.2.10:3306"
	result, err := probeAssetDomainLiveness(context.Background(), dto.CreateScanTaskRequest{
		ProbeConcurrency: 1,
		Timeout:          1,
		Retries:          0,
	}, []string{target}, nil, nil, nil)
	if err != nil {
		t.Fatalf("probeAssetDomainLiveness() error = %v", err)
	}

	if len(result.Observations) != 0 {
		t.Fatalf("Observations = %v, want no HTTP alive observations", result.Observations)
	}
	if len(result.UnresponsiveFingerprintTargets) != 1 {
		t.Fatalf("UnresponsiveFingerprintTargets = %v, want one non-http fingerprint target", result.UnresponsiveFingerprintTargets)
	}
	if result.UnresponsiveFingerprintTargets[0].Input != target {
		t.Fatalf("UnresponsiveFingerprintTargets[0].Input = %q, want original target", result.UnresponsiveFingerprintTargets[0].Input)
	}
	if len(result.Fingerprints) != 1 || result.Fingerprints[0].HTTPAlive {
		t.Fatalf("Fingerprints = %+v, want http_alive=false cache marker", result.Fingerprints)
	}
}

func TestProbeAssetDomainLivenessRecordsRedirectObservation(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><head><title>Final Title</title></head><body>ok</body></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	target := "http://localhost:" + parsed.Port() + "/start"

	result, err := probeAssetDomainLiveness(context.Background(), dto.CreateScanTaskRequest{
		ProbeConcurrency: 1,
		Timeout:          3,
		MaxRedirects:     3,
		ResponseReadSize: 1024 * 1024,
	}, []string{target}, nil, nil, nil)
	if err != nil {
		t.Fatalf("probeAssetDomainLiveness() error = %v", err)
	}
	if len(result.Observations) != 1 {
		t.Fatalf("Observations = %v, want exactly one", result.Observations)
	}

	observation := result.Observations[0]
	if observation.HTTPStatusCode != http.StatusFound {
		t.Fatalf("HTTPStatusCode = %d, want %d", observation.HTTPStatusCode, http.StatusFound)
	}
	if observation.Title != "Final Title" {
		t.Fatalf("Title = %q, want Final Title", observation.Title)
	}
	if !strings.Contains(observation.Request, "/final") {
		t.Fatalf("Request = %q, want final redirect request", observation.Request)
	}
	if !strings.Contains(observation.Response, "HTTP/1.1 200 OK") || !strings.Contains(observation.Response, "Final Title") {
		t.Fatalf("Response = %q, want final response", observation.Response)
	}
	if len(result.FingerprintTargets) != 1 {
		t.Fatalf("FingerprintTargets = %v, want exactly one target", result.FingerprintTargets)
	}
	if result.FingerprintTargets[0].Input != target {
		t.Fatalf("FingerprintTargets[0].Input = %q, want original target %q", result.FingerprintTargets[0].Input, target)
	}
	if !strings.HasSuffix(result.FingerprintTargets[0].FinalURL, "/final") {
		t.Fatalf("FingerprintTargets[0].FinalURL = %q, want final redirect URL", result.FingerprintTargets[0].FinalURL)
	}
}

func TestProbeAssetDomainLivenessRecordsRequestStats(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	state := &scanruntime.State{}
	if _, err := probeAssetDomainLiveness(context.Background(), dto.CreateScanTaskRequest{
		ProbeConcurrency: 1,
		Timeout:          3,
	}, []string{server.URL}, nil, state, nil); err != nil {
		t.Fatalf("probeAssetDomainLiveness() error = %v", err)
	}

	progress := state.SnapshotProgress()
	if progress.TotalRequests != 0 || progress.Requests != 1 {
		t.Fatalf("progress = %+v, want one pre-scan request counted as actual request with deferred total", progress)
	}
	if progress.ProgressStatus != "calculating" {
		t.Fatalf("ProgressStatus = %q, want calculating while pre-scan total is deferred", progress.ProgressStatus)
	}
}

func TestProbeAssetDomainLivenessReusesProjectCache(t *testing.T) {
	t.Parallel()

	var requestCount atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requestCount.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><title>Cached Probe</title><body>ok</body></html>`))
	}))
	defer server.Close()

	projectPath := filepath.Join(t.TempDir(), "project")
	request := dto.CreateScanTaskRequest{
		Project:          true,
		ProjectPath:      projectPath,
		ProbeConcurrency: 1,
		Timeout:          3,
	}

	firstState := &scanruntime.State{}
	firstResult, err := probeAssetDomainLiveness(context.Background(), request, []string{server.URL}, nil, firstState, nil)
	if err != nil {
		t.Fatalf("first probeAssetDomainLiveness() error = %v", err)
	}
	if requestCount.Load() != 1 {
		t.Fatalf("requestCount after first probe = %d, want 1", requestCount.Load())
	}
	if len(firstResult.Observations) != 1 || firstResult.Observations[0].Title != "Cached Probe" {
		t.Fatalf("first observations = %+v, want cached probe title", firstResult.Observations)
	}
	if firstState.SnapshotProgress().Requests != 1 {
		t.Fatalf("first progress = %+v, want one actual request", firstState.SnapshotProgress())
	}

	secondState := &scanruntime.State{}
	secondResult, err := probeAssetDomainLiveness(context.Background(), request, []string{server.URL}, nil, secondState, nil)
	if err != nil {
		t.Fatalf("second probeAssetDomainLiveness() error = %v", err)
	}
	if requestCount.Load() != 1 {
		t.Fatalf("requestCount after cached probe = %d, want 1", requestCount.Load())
	}
	if len(secondResult.Observations) != 1 || secondResult.Observations[0].Title != "Cached Probe" {
		t.Fatalf("second observations = %+v, want cached probe title", secondResult.Observations)
	}
	if secondState.SnapshotProgress().Requests != 0 {
		t.Fatalf("second progress = %+v, want no actual request on project cache hit", secondState.SnapshotProgress())
	}
}

func TestAssetDomainRegion(t *testing.T) {
	t.Parallel()

	networkRegions := buildAssetDomainNetworkRegions([]repository.AssetDomainNetworkItem{
		{ItemName: "10.0.0.0/8", SmallCategory: "生产内网"},
		{ItemName: "198.51.100.41-100", SmallCategory: "公网业务段"},
		{ItemName: "203.0.113.100-41", SmallCategory: "反向无效段"},
		{ItemName: "invalid-cidr", SmallCategory: "无效网段"},
	})
	tests := []struct {
		name   string
		domain string
		want   string
	}{
		{
			name:   "ip in network",
			domain: "10.10.11.65:8889",
			want:   "生产内网",
		},
		{
			name:   "ip in last octet range",
			domain: "198.51.100.41:443",
			want:   "公网业务段",
		},
		{
			name:   "ip at last octet range end",
			domain: "198.51.100.100:443",
			want:   "公网业务段",
		},
		{
			name:   "ip outside last octet range",
			domain: "198.51.100.101:443",
			want:   "未知",
		},
		{
			name:   "ip outside network",
			domain: "192.0.2.10:443",
			want:   "未知",
		},
		{
			name:   "reversed last octet range ignored",
			domain: "203.0.113.50:443",
			want:   "未知",
		},
		{
			name:   "domain with internal label suffix",
			domain: "service-int.example.test:443",
			want:   "内网",
		},
		{
			name:   "domain without internal suffix",
			domain: "api.example.com:443",
			want:   "外网",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := assetDomainRegion(tc.domain, networkRegions); got != tc.want {
				t.Fatalf("assetDomainRegion(%q) = %q, want %q", tc.domain, got, tc.want)
			}
		})
	}
}

func TestSyncAliveAssetDomainsBeforeScanDoesNotSyncRawIPTargetsToAssetHosts(t *testing.T) {
	t.Parallel()

	domainRepo := &assetDomainRepositoryStub{
		networkItems: []repository.AssetDomainNetworkItem{
			{ItemName: "10.0.100.0/24", SmallCategory: "生产内网"},
		},
	}
	hostRepo := &assetHostRepositoryStub{}
	svc := &scanTaskService{
		assetDomainRepository: domainRepo,
		assetHostRepository:   hostRepo,
	}

	if _, err := svc.syncAliveAssetDomainsBeforeScan(context.Background(), dto.CreateScanTaskRequest{
		DisableHTTPProbe: true,
	}, []string{
		"10.0.100.123:8660,mysql",
		"10.0.100.153:8670,redis",
		"example.com:443",
	}, nil, "", "", nil, nil); err != nil {
		t.Fatalf("syncAliveAssetDomainsBeforeScan() error = %v", err)
	}

	if len(hostRepo.observationValues) != 0 {
		t.Fatalf("host observations = %+v, want no host records before fingerprint evidence", hostRepo.observationValues)
	}
	if len(domainRepo.syncObservationValues) != 0 {
		t.Fatalf("domain observations = %+v, want HTTP probe skipped", domainRepo.syncObservationValues)
	}
}

func TestSyncAliveAssetDomainsBeforeScanDoesNotSyncUnprobedIPTargetsToAssetHostPorts(t *testing.T) {
	t.Parallel()

	domainRepo := &assetDomainRepositoryStub{
		networkItems: []repository.AssetDomainNetworkItem{
			{ItemName: "10.0.100.0/24", SmallCategory: "生产内网"},
		},
	}
	hostPortRepo := &assetHostPortRepositoryStub{}
	svc := &scanTaskService{
		assetDomainRepository:   domainRepo,
		assetHostPortRepository: hostPortRepo,
	}

	if _, err := svc.syncAliveAssetDomainsBeforeScan(context.Background(), dto.CreateScanTaskRequest{
		DisableHTTPProbe: true,
	}, []string{
		"10.0.100.153:9999,redis",
	}, nil, "", "", nil, nil); err != nil {
		t.Fatalf("syncAliveAssetDomainsBeforeScan() error = %v", err)
	}

	if len(hostPortRepo.observationValues) != 0 {
		t.Fatalf("host port observations = %+v, want no port record without liveness or fingerprint evidence", hostPortRepo.observationValues)
	}
}

func TestSyncAssetServiceAssetsRoutesIPEndpointsToHostPorts(t *testing.T) {
	t.Parallel()

	domainRepo := &assetDomainRepositoryStub{}
	hostRepo := &assetHostRepositoryStub{}
	hostPortRepo := &assetHostPortRepositoryStub{}
	svc := &scanTaskService{
		assetDomainRepository:   domainRepo,
		assetHostRepository:     hostRepo,
		assetHostPortRepository: hostPortRepo,
	}

	if err := svc.syncAssetServiceAssets(context.Background(), []repository.AssetDomainServiceAssetObservation{{
		Domain:     "10.0.100.153:8664",
		AppName:    "redis",
		AppVersion: "7.2.1",
	}}, []string{"10.0.100.153:8664"}, buildAssetDomainNetworkRegions([]repository.AssetDomainNetworkItem{
		{ItemName: "10.0.100.0/24", SmallCategory: "生产内网"},
	}), nil, time.Date(2026, 10, 9, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("syncAssetServiceAssets() error = %v", err)
	}

	if len(domainRepo.syncServiceAssetObservations) != 0 {
		t.Fatalf("domain service asset syncs = %+v, want none for IP endpoint", domainRepo.syncServiceAssetObservations)
	}
	if len(hostRepo.observationValues) != 1 || len(hostRepo.observationValues[0]) != 1 {
		t.Fatalf("host syncs = %+v, want one fingerprint-backed IP host", hostRepo.observationValues)
	}
	host := hostRepo.observationValues[0][0]
	if host.IPAddress != "10.0.100.153" || host.Region != "生产内网" || !host.IsAlive {
		t.Fatalf("host observation = %+v, want fingerprint-backed alive host", host)
	}
	if len(hostPortRepo.observationValues) != 1 || len(hostPortRepo.observationValues[0]) != 1 {
		t.Fatalf("host port syncs = %+v, want one IP endpoint observation", hostPortRepo.observationValues)
	}
	got := hostPortRepo.observationValues[0][0]
	if got.IPAddress != "10.0.100.153" || got.PortProtocol != "tcp" || got.PortNumber != 8664 || got.ServiceName != "redis" || got.AppName != "redis" || got.AppVersion != "7.2.1" || got.Region != "生产内网" {
		t.Fatalf("host port observation = %+v, want redis endpoint with version", got)
	}
}

func TestSyncAssetServiceAssetsKeepsMultipleFingerprintsOnSameIPPort(t *testing.T) {
	t.Parallel()

	hostPortRepo := &assetHostPortRepositoryStub{}
	svc := &scanTaskService{assetHostPortRepository: hostPortRepo}
	if err := svc.syncAssetServiceAssets(context.Background(), []repository.AssetDomainServiceAssetObservation{
		{Domain: "10.0.100.153:8080", AppName: "nginx"},
		{Domain: "10.0.100.153:8080", AppName: "tomcat"},
	}, nil, nil, nil, time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("syncAssetServiceAssets() error = %v", err)
	}
	if len(hostPortRepo.observationValues) != 1 || len(hostPortRepo.observationValues[0]) != 2 {
		t.Fatalf("host port observations = %+v, want two fingerprints on one port", hostPortRepo.observationValues)
	}
	if got := hostPortRepo.observationValues[0]; got[0].ServiceName != "nginx" || got[1].ServiceName != "tomcat" {
		t.Fatalf("host port services = %+v, want nginx and tomcat", got)
	}
}

func TestSyncAssetServiceAssetsKeepsHTTPServiceForHTTPProbedIPEndpoint(t *testing.T) {
	t.Parallel()

	domainRepo := &assetDomainRepositoryStub{}
	hostRepo := &assetHostRepositoryStub{}
	hostPortRepo := &assetHostPortRepositoryStub{}
	svc := &scanTaskService{
		assetDomainRepository:   domainRepo,
		assetHostRepository:     hostRepo,
		assetHostPortRepository: hostPortRepo,
	}

	networkRegions := buildAssetDomainNetworkRegions([]repository.AssetDomainNetworkItem{
		{ItemName: "10.0.0.0/8", SmallCategory: "生产内网"},
	})
	if err := svc.syncAssetServiceAssets(context.Background(), []repository.AssetDomainServiceAssetObservation{{
		Domain:     "10.10.11.65:8889",
		AppName:    "nginx",
		AppVersion: "1.24.0",
	}}, []string{"10.10.11.65:8889"}, networkRegions, []repository.AssetDomainObservation{{
		Domain: "10.10.11.65:8889",
	}}, time.Date(2026, 10, 9, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("syncAssetServiceAssets() error = %v", err)
	}

	if len(domainRepo.syncServiceAssetObservations) != 1 || len(domainRepo.syncServiceAssetObservations[0]) != 1 {
		t.Fatalf("domain service asset syncs = %+v, want one HTTP IP endpoint component", domainRepo.syncServiceAssetObservations)
	}
	domainAsset := domainRepo.syncServiceAssetObservations[0][0]
	if domainAsset.Domain != "10.10.11.65:8889" || domainAsset.AppName != "nginx" || domainAsset.AppVersion != "1.24.0" {
		t.Fatalf("domain service asset = %+v, want nginx component for HTTP IP endpoint", domainAsset)
	}
	if len(domainRepo.syncServiceAssetCheckedDomains) != 1 {
		t.Fatalf("domain service checked domain calls = %+v, want one call", domainRepo.syncServiceAssetCheckedDomains)
	}
	if got := domainRepo.syncServiceAssetCheckedDomains[0]; len(got) != 1 || got[0] != "10.10.11.65:8889" {
		t.Fatalf("domain service checked domains = %v, want HTTP IP endpoint checked domain", got)
	}
	if len(hostPortRepo.observationValues) != 1 || len(hostPortRepo.observationValues[0]) != 1 {
		t.Fatalf("host port syncs = %+v, want one HTTP endpoint observation", hostPortRepo.observationValues)
	}
	if len(hostRepo.observationValues) != 1 || len(hostRepo.observationValues[0]) != 1 {
		t.Fatalf("host syncs = %+v, want one HTTP fingerprint-backed IP host", hostRepo.observationValues)
	}
	got := hostPortRepo.observationValues[0][0]
	if got.IPAddress != "10.10.11.65" || got.PortProtocol != "tcp" || got.PortNumber != 8889 || got.ServiceName != "http" || got.AppName != "http" || got.AppVersion != "" || got.Region != "生产内网" {
		t.Fatalf("host port observation = %+v, want HTTP service/app for probed HTTP endpoint", got)
	}
}

func TestBuildAssetHostPortObservationsFromDomainObservationsSkipsDomainEndpoints(t *testing.T) {
	t.Parallel()

	observations := buildAssetHostPortObservationsFromDomainObservations(context.Background(), []repository.AssetDomainObservation{
		{Domain: "localhost:8080"},
		{Domain: "https://example.com"},
		{Domain: "10.0.100.153:8664"},
	}, buildAssetDomainNetworkRegions([]repository.AssetDomainNetworkItem{
		{ItemName: "10.0.100.0/24", SmallCategory: "生产内网"},
	}))

	if len(observations) != 1 {
		t.Fatalf("observations = %+v, want only one IP endpoint observation", observations)
	}
	got := observations[0]
	if got.IPAddress != "10.0.100.153" || got.PortNumber != 8664 || got.ServiceName != "http" || got.AppName != "http" || !got.IsAlive {
		t.Fatalf("observation = %+v, want alive HTTP host port for explicit IP endpoint", got)
	}
	if got.Region != "生产内网" {
		t.Fatalf("Region = %q, want 生产内网", got.Region)
	}
}

func TestSyncAliveAssetHostPortsFromDomainObservationsCreatesHostWithoutFingerprint(t *testing.T) {
	t.Parallel()

	hostRepo := &assetHostRepositoryStub{}
	hostPortRepo := &assetHostPortRepositoryStub{}
	svc := &scanTaskService{
		assetHostRepository:     hostRepo,
		assetHostPortRepository: hostPortRepo,
	}

	if err := svc.syncAliveAssetHostPortsFromDomainObservations(context.Background(), []repository.AssetDomainObservation{{
		Domain: "172.16.111.215:8899",
	}}, buildAssetDomainNetworkRegions([]repository.AssetDomainNetworkItem{{
		ItemName:      "172.16.0.0/16",
		SmallCategory: "办公网-软件园办公区",
	}}), nil); err != nil {
		t.Fatalf("syncAliveAssetHostPortsFromDomainObservations() error = %v", err)
	}

	if len(hostRepo.observationValues) != 1 || len(hostRepo.observationValues[0]) != 1 {
		t.Fatalf("host syncs = %+v, want one alive host", hostRepo.observationValues)
	}
	host := hostRepo.observationValues[0][0]
	if host.IPAddress != "172.16.111.215" || host.Region != "办公网-软件园办公区" || !host.IsAlive {
		t.Fatalf("host observation = %+v, want alive host from probe-only evidence", host)
	}
	if len(hostPortRepo.observationValues) != 1 || len(hostPortRepo.observationValues[0]) != 1 {
		t.Fatalf("host port syncs = %+v, want one alive port", hostPortRepo.observationValues)
	}
}

func TestSyncAssetServiceAssetsKeepsDomainEndpointsOutOfHostAssets(t *testing.T) {
	t.Parallel()

	domainRepo := &assetDomainRepositoryStub{}
	hostRepo := &assetHostRepositoryStub{}
	hostPortRepo := &assetHostPortRepositoryStub{}
	svc := &scanTaskService{
		assetDomainRepository:   domainRepo,
		assetHostRepository:     hostRepo,
		assetHostPortRepository: hostPortRepo,
	}

	if err := svc.syncAssetServiceAssets(context.Background(), []repository.AssetDomainServiceAssetObservation{{
		Domain:     "localhost:8080",
		AppName:    "nginx",
		AppVersion: "1.24.0",
	}}, []string{"localhost:8080"}, nil, []repository.AssetDomainObservation{{
		Domain: "localhost:8080",
	}}, time.Date(2026, 10, 9, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("syncAssetServiceAssets() error = %v", err)
	}

	if len(domainRepo.syncServiceAssetObservations) != 1 || len(domainRepo.syncServiceAssetObservations[0]) != 1 {
		t.Fatalf("domain service asset syncs = %+v, want one domain endpoint component", domainRepo.syncServiceAssetObservations)
	}
	gotDomain := domainRepo.syncServiceAssetObservations[0][0]
	if gotDomain.Domain != "localhost:8080" || gotDomain.AppName != "nginx" || gotDomain.AppVersion != "1.24.0" {
		t.Fatalf("domain service asset = %+v, want nginx component on domain endpoint", gotDomain)
	}
	if len(hostRepo.observationValues) != 0 {
		t.Fatalf("host syncs = %+v, want no host assets for domain endpoint", hostRepo.observationValues)
	}
	if len(hostPortRepo.observationValues) != 0 {
		t.Fatalf("host port syncs = %+v, want no host port assets for domain endpoint", hostPortRepo.observationValues)
	}
}

func TestBuildInactiveAssetHostHTTPPortObservationsUsesInactiveIPDomains(t *testing.T) {
	t.Parallel()

	observations := buildInactiveAssetHostHTTPPortObservations([]string{
		"10.0.100.153:80",
		"app.example.com:80",
		"10.0.100.156",
		"10.0.100.157:70000",
		"10.0.100.158:8080",
		"http://10.0.100.158:8080",
	}, []repository.AssetDomainObservation{{
		Domain: "10.0.100.158:8080",
	}}, buildAssetDomainNetworkRegions([]repository.AssetDomainNetworkItem{
		{ItemName: "10.0.100.0/24", SmallCategory: "生产内网"},
	}))

	if len(observations) != 1 {
		t.Fatalf("observations = %+v, want one inactive http port", observations)
	}
	got := observations[0]
	if got.IPAddress != "10.0.100.153" || got.PortProtocol != "tcp" || got.PortNumber != 80 || got.ServiceName != "http" || got.AppName != "http" || got.IsAlive {
		t.Fatalf("observation = %+v, want inactive http port for down IP domain", got)
	}
	if got.Region != "生产内网" {
		t.Fatalf("Region = %q, want 生产内网", got.Region)
	}
}

func TestAssetDomainProbeFinishedMessage(t *testing.T) {
	t.Parallel()

	got := assetDomainProbeFinishedMessage(3, 2)
	want := "扫描前域名资产存活 & 指纹探测完成，本次扫描存活 3 个"
	if got != want {
		t.Fatalf("assetDomainProbeFinishedMessage() = %q, want %q", got, want)
	}
}

func TestAssetDomainProbeHostCounts(t *testing.T) {
	t.Parallel()

	alive := func(target string, domains ...string) assetDomainProbeTargetResult {
		return assetDomainProbeTargetResult{
			Target: target, CheckedDomains: domains,
			Observations: []repository.AssetDomainObservation{{Domain: domains[len(domains)-1], HTTPStatusCode: http.StatusForbidden}},
		}
	}
	down := func(target string, domains ...string) assetDomainProbeTargetResult {
		return assetDomainProbeTargetResult{Target: target, CheckedDomains: domains}
	}
	tests := []struct {
		name                string
		targets             []assetDomainProbeTargetResult
		wantAlive, wantDown int
	}{
		{name: "empty"},
		{name: "https failed http succeeded", targets: []assetDomainProbeTargetResult{alive("a.example.com", "a.example.com:443", "a.example.com:80")}, wantAlive: 1},
		{name: "both protocols failed", targets: []assetDomainProbeTargetResult{down("a.example.com", "a.example.com:443", "a.example.com:80")}, wantDown: 1},
		{name: "duplicate observations", targets: []assetDomainProbeTargetResult{{
			Target: "a.example.com", CheckedDomains: []string{"a.example.com:443", "a.example.com:80"},
			Observations: []repository.AssetDomainObservation{{Domain: "a.example.com:443"}, {Domain: "a.example.com:80"}, {Domain: "a.example.com:80"}},
		}}, wantAlive: 1},
		{name: "duplicate target success wins", targets: []assetDomainProbeTargetResult{
			down(" A.EXAMPLE.COM ", "a.example.com:443"), alive("a.example.com", "a.example.com:80"), down("a.example.com", "a.example.com:443"),
		}, wantAlive: 1},
		{name: "explicit endpoints remain separate", targets: []assetDomainProbeTargetResult{
			alive("a.example.com:80", "a.example.com:80"), down("a.example.com:443", "a.example.com:443"),
		}, wantAlive: 1, wantDown: 1},
		{name: "unprobed and empty targets ignored", targets: []assetDomainProbeTargetResult{
			{Target: "a.example.com"}, down(" ", "a.example.com:80"),
		}},
		{name: "ten targets fifteen endpoints", targets: []assetDomainProbeTargetResult{
			alive("a.example.com", "a.example.com:443"), alive("b.example.com", "b.example.com:443"),
			alive("c.example.com", "c.example.com:443"), alive("d.example.com", "d.example.com:443"),
			alive("e.example.com", "e.example.com:443"), alive("f.example.com", "f.example.com:443", "f.example.com:80"),
			down("g.example.com", "g.example.com:443", "g.example.com:80"), down("h.example.com", "h.example.com:443", "h.example.com:80"),
			down("i.example.com", "i.example.com:443", "i.example.com:80"), down("j.example.com", "j.example.com:443", "j.example.com:80"),
		}, wantAlive: 6, wantDown: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := assetDomainLivenessProbeResult{TargetResults: tt.targets}
			for _, target := range tt.targets {
				result.Observations = append(result.Observations, target.Observations...)
				result.CheckedDomains = append(result.CheckedDomains, target.CheckedDomains...)
			}
			gotAlive, gotDown := assetDomainProbeHostCounts(result)
			if gotAlive != tt.wantAlive || gotDown != tt.wantDown {
				t.Fatalf("assetDomainProbeHostCounts() = (%d, %d), want (%d, %d)", gotAlive, gotDown, tt.wantAlive, tt.wantDown)
			}
		})
	}
}

func TestAssetDomainProbeHostCountsWithCachedAndFreshResults(t *testing.T) {
	t.Parallel()

	cache := &assetDomainPreflightCache{Version: 1, Targets: []assetDomainPreflightTarget{
		{Target: "a.example.com", ProbeDone: true, WappalyzerDone: true,
			CheckedDomains: []string{"a.example.com:443", "a.example.com:80"},
			Observations:   []repository.AssetDomainObservation{{Domain: "a.example.com:80", HTTPStatusCode: http.StatusOK}}},
		{Target: "b.example.com", ProbeDone: true, WappalyzerDone: true,
			CheckedDomains: []string{"b.example.com:443", "b.example.com:80"}},
	}}
	path := filepath.Join(t.TempDir(), "preflight.json")
	if err := writeAssetDomainPreflightCache(path, cache); err != nil {
		t.Fatal(err)
	}
	restored, err := readAssetDomainPreflightCache(path)
	if err != nil {
		t.Fatal(err)
	}
	result, pending := restored.splitCompletedTargets([]string{"a.example.com", "b.example.com", "c.example.com"}, dto.CreateScanTaskRequest{AutomaticScan: true})
	if !reflect.DeepEqual(pending, []string{"c.example.com"}) {
		t.Fatalf("pending = %v", pending)
	}
	if alive, down := assetDomainProbeHostCounts(result); alive != 1 || down != 1 {
		t.Fatalf("cached counts = (%d, %d), want (1, 1)", alive, down)
	}
	result.merge(assetDomainLivenessProbeResult{TargetResults: []assetDomainProbeTargetResult{{
		Target: "c.example.com", CheckedDomains: []string{"c.example.com:443"},
		Observations: []repository.AssetDomainObservation{{Domain: "c.example.com:443", HTTPStatusCode: http.StatusOK}},
	}}})
	if alive, down := assetDomainProbeHostCounts(result); alive != 2 || down != 1 {
		t.Fatalf("merged counts = (%d, %d), want (2, 1)", alive, down)
	}
}

func TestAssetDomainComponentCountSummary(t *testing.T) {
	t.Parallel()

	got := assetDomainComponentCountSummary([]repository.AssetDomainServiceAssetObservation{
		{Domain: "app.example.com:443", AppName: "nginx"},
		{Domain: "api.example.com:443", AppName: "tomcat"},
		{Domain: "app.example.com:443", AppName: "nginx"},
	})
	want := "共识别到 2 个组件"
	if got != want {
		t.Fatalf("assetDomainComponentCountSummary() = %q, want %q", got, want)
	}

	empty := assetDomainComponentCountSummary(nil)
	if empty != "共识别到 0 个组件" {
		t.Fatalf("assetDomainComponentCountSummary(nil) = %q, want zero summary", empty)
	}
}

func TestRecordAssetDomainFingerprintObservationsCountsUniqueTechResults(t *testing.T) {
	t.Parallel()

	state := &scanruntime.State{}
	recordAssetDomainFingerprintObservations(state, []repository.AssetDomainServiceAssetObservation{
		{Domain: "example.com:443", AppName: "nginx"},
		{Domain: "example.com:443", AppName: "Nginx"},
		{Domain: "example.com:443", AppName: "php"},
	})

	summary := state.SnapshotResultSummary()
	if summary.TechCount != 2 {
		t.Fatalf("TechCount = %d, want 2 unique fingerprint observations", summary.TechCount)
	}
	if summary.InfoCount != 0 {
		t.Fatalf("InfoCount = %d, want fingerprint observations excluded from info count", summary.InfoCount)
	}
}

func TestSyncAliveAssetDomainsBeforeScanUpdatesDomainLiveness(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	repo := &assetDomainRepositoryStub{}
	svc := &scanTaskService{assetDomainRepository: repo}
	state := &scanruntime.State{}
	queue := newAssetDomainServiceAssetQueue(svc, state)
	defer queue.CloseAndWait()

	if _, err := svc.syncAliveAssetDomainsBeforeScan(context.Background(), dto.CreateScanTaskRequest{
		AutomaticScan:    true,
		ProbeConcurrency: 1,
		Timeout:          3,
	}, []string{server.URL, "http://127.0.0.1:1"}, state, "", "", queue, nil); err != nil {
		t.Fatalf("syncAliveAssetDomainsBeforeScan() error = %v", err)
	}

	if len(repo.syncServiceAssetCheckedDomains) != 1 {
		t.Fatalf("SyncServiceAssets calls = %d, want 1", len(repo.syncServiceAssetCheckedDomains))
	}
	if len(repo.syncObservationCheckedDomains) != 1 {
		t.Fatalf("SyncObservations calls = %d, want 1", len(repo.syncObservationCheckedDomains))
	}
	if got := repo.syncObservationCheckedDomains[0]; len(got) != 2 {
		t.Fatalf("pre-scan SyncObservations checkedDomains = %v, want alive and unresponsive endpoints", got)
	}
	if got := repo.syncObservationValues[0]; len(got) != 1 {
		t.Fatalf("pre-scan SyncObservations observations = %+v, want only the responsive endpoint", got)
	}
	if got := repo.syncServiceAssetCheckedDomains[0]; len(got) != 0 {
		t.Fatalf("pre-scan SyncServiceAssets checkedDomains = %v, want nil/empty to defer stale marking", got)
	}
	if checked := queue.CheckedDomains(); len(checked) != 2 {
		t.Fatalf("queue.CheckedDomains() = %v, want both probed endpoints recorded", checked)
	}
}

func TestSyncAliveAssetDomainsBeforeScanReusesPreflightCache(t *testing.T) {
	t.Parallel()

	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	parsed, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	domain := "localhost:" + parsed.Port()
	taskDir := t.TempDir()
	preflightCachePath := taskDir + "/asset-domain-preflight.json"
	fingerprintCachePath := taskDir + "/asset-domain-fingerprints.json"
	cache := &assetDomainPreflightCache{}
	cache.upsertProbeResults([]assetDomainProbeTargetResult{{
		Target:         server.URL,
		CheckedDomains: []string{domain},
		Observations: []repository.AssetDomainObservation{{
			Domain:         domain,
			HTTPStatusCode: http.StatusNoContent,
		}},
		ServiceAssets: []repository.AssetDomainServiceAssetObservation{{
			Domain:  domain,
			AppName: "nginx",
		}},
		Fingerprints: []assetDomainFingerprintCacheEntry{{
			Target:    server.URL,
			Domain:    domain,
			HTTPAlive: true,
			Components: []assetDomainFingerprintCacheComponent{{
				Domain:  domain,
				AppName: "nginx",
			}},
		}},
		FingerprintTargets: []assetDomainFingerprintTarget{{
			Input:  server.URL,
			Domain: domain,
		}},
	}})
	if err := writeAssetDomainPreflightCache(preflightCachePath, cache); err != nil {
		t.Fatalf("writeAssetDomainPreflightCache() error = %v", err)
	}

	repo := &assetDomainRepositoryStub{}
	svc := &scanTaskService{assetDomainRepository: repo}
	state := &scanruntime.State{}
	queue := newAssetDomainServiceAssetQueue(svc, state)
	defer queue.CloseAndWait()

	if _, err := svc.syncAliveAssetDomainsBeforeScan(context.Background(), dto.CreateScanTaskRequest{
		AutomaticScan: true,
	}, []string{server.URL}, state, fingerprintCachePath, preflightCachePath, queue, nil); err != nil {
		t.Fatalf("syncAliveAssetDomainsBeforeScan() error = %v", err)
	}

	if got := requests.Load(); got != 0 {
		t.Fatalf("preflight HTTP requests = %d, want 0 when cache is complete", got)
	}
	if progress := state.SnapshotProgress(); progress.Requests != 0 || progress.TotalRequests != 0 {
		t.Fatalf("progress = %+v, want no duplicated preflight request stats", progress)
	}
	if len(repo.syncObservationValues) != 1 || len(repo.syncObservationValues[0]) != 1 {
		t.Fatalf("SyncObservations = %+v, want cached observation synced", repo.syncObservationValues)
	}
	if len(repo.syncServiceAssetObservations) != 1 || len(repo.syncServiceAssetObservations[0]) != 1 {
		t.Fatalf("SyncServiceAssets = %+v, want cached service asset synced", repo.syncServiceAssetObservations)
	}
	data, err := os.ReadFile(fingerprintCachePath)
	if err != nil {
		t.Fatalf("ReadFile fingerprint cache error = %v", err)
	}
	if !strings.Contains(string(data), `"http_alive":true`) || !strings.Contains(string(data), `"nginx"`) {
		t.Fatalf("fingerprint cache = %s, want reused cached fingerprint data", string(data))
	}
}

func TestAssetDomainPreflightCacheRequiresActiveFingerprintForManualScan(t *testing.T) {
	t.Parallel()

	cache := &assetDomainPreflightCache{}
	cache.upsertProbeResults([]assetDomainProbeTargetResult{{
		Target:         "https://app.example.com",
		CheckedDomains: []string{"app.example.com:443"},
		FingerprintTargets: []assetDomainFingerprintTarget{{
			Input:  "https://app.example.com",
			Domain: "app.example.com:443",
		}},
	}})

	completed, pending := cache.splitCompletedTargets([]string{"https://app.example.com"}, dto.CreateScanTaskRequest{})
	if len(completed.CheckedDomains) != 0 || len(pending) != 1 {
		t.Fatalf("manual completed=%+v pending=%v, want target pending before active fingerprint completes", completed, pending)
	}

	cache.markActiveFingerprintDone([]assetDomainFingerprintTarget{{
		Input:  "https://app.example.com",
		Domain: "app.example.com:443",
	}}, []repository.AssetDomainServiceAssetObservation{{
		Domain:  "app.example.com:443",
		AppName: "tomcat",
	}})
	completed, pending = cache.splitCompletedTargets([]string{"https://app.example.com"}, dto.CreateScanTaskRequest{})
	if len(pending) != 0 || len(completed.CheckedDomains) != 1 || len(completed.ServiceAssets) != 1 {
		t.Fatalf("manual completed=%+v pending=%v, want target reused after active fingerprint completes", completed, pending)
	}
}

func TestCloseAssetDomainServiceAssetQueueDoesNotResyncDomainLiveness(t *testing.T) {
	t.Parallel()

	repo := &assetDomainRepositoryStub{}
	hostPortRepo := &assetHostPortRepositoryStub{}
	svc := &scanTaskService{assetDomainRepository: repo, assetHostPortRepository: hostPortRepo}
	queue := newAssetDomainServiceAssetQueue(svc)
	queue.RecordCheckedDomains([]string{"app.example.com:443", "down.example.com:443"})
	queue.RecordDomainObservations([]repository.AssetDomainObservation{{
		Domain:         "app.example.com:443",
		HTTPStatusCode: http.StatusOK,
	}})
	svc.closeAssetDomainServiceAssetQueue(&scanTaskRuntime{assetDomainServiceAssetQueue: queue})

	if len(repo.syncObservationCheckedDomains) != 0 {
		t.Fatalf("SyncObservations calls = %d, want no domain liveness resync at task completion", len(repo.syncObservationCheckedDomains))
	}
	if len(hostPortRepo.observationValues) != 0 || len(hostPortRepo.inactiveObservationValues) != 0 || len(hostPortRepo.staleTargets) != 0 {
		t.Fatalf("host port syncs at task completion: observations=%v inactive=%v stale=%v", hostPortRepo.observationValues, hostPortRepo.inactiveObservationValues, hostPortRepo.staleTargets)
	}
}

func TestFingerprintTargetCompletionMarksStaleWithoutFinalResync(t *testing.T) {
	t.Parallel()

	repo := &assetDomainRepositoryStub{}
	repo.markServiceAssetSignal = make(chan struct{}, 1)
	svc := &scanTaskService{assetDomainRepository: repo}
	queue := newAssetDomainServiceAssetQueue(svc)
	queue.RecordCheckedDomains([]string{"app.example.com:443", "other.example.com:443"})
	queue.RecordDomainObservations([]repository.AssetDomainObservation{{Domain: "app.example.com:443"}})
	queue.record([]repository.AssetDomainServiceAssetObservation{{
		Domain:  "app.example.com:443",
		AppName: "nginx",
	}})
	queue.Enqueue(assetDomainServiceAssetResultEvent{completedTarget: "https://app.example.com"})
	select {
	case <-repo.markServiceAssetSignal:
	case <-time.After(3 * time.Second):
		t.Fatal("first target did not sync before other targets or task completion")
	}
	svc.closeAssetDomainServiceAssetQueue(&scanTaskRuntime{assetDomainServiceAssetQueue: queue})

	if len(repo.markServiceAssetCheckedDomains) != 1 {
		t.Fatalf("MarkServiceAssetsInactive calls = %d, want 1", len(repo.markServiceAssetCheckedDomains))
	}
	if got := repo.markServiceAssetCheckedDomains[0]; len(got) != 1 || got[0] != "app.example.com:443" {
		t.Fatalf("completed target checkedDomains = %v, want only completed domain", got)
	}
	if got := repo.markServiceAssetObservations[0]; len(got) != 1 || got[0].AppName != "nginx" {
		t.Fatalf("completed target observations = %+v, want recorded nginx observation", got)
	}
	if len(repo.syncServiceAssetCheckedDomains) != 0 {
		t.Fatalf("SyncServiceAssets calls = %d, want no final component resync", len(repo.syncServiceAssetCheckedDomains))
	}
}

func TestFingerprintTargetCompletionRequiresStaleSyncEnabled(t *testing.T) {
	t.Parallel()

	repo := &assetDomainRepositoryStub{}
	svc := &scanTaskService{assetDomainRepository: repo}
	queue := newAssetDomainServiceAssetQueue(svc)
	queue.SetFingerprintStaleSyncEnabled(false)
	queue.RecordCheckedDomains([]string{"app.example.com:443"})
	queue.Enqueue(assetDomainServiceAssetResultEvent{completedTarget: "https://app.example.com"})
	queue.CloseAndWait()
	if len(repo.markServiceAssetCheckedDomains) != 0 {
		t.Fatalf("MarkServiceAssetsInactive calls = %d, want none with fingerprint sync disabled", len(repo.markServiceAssetCheckedDomains))
	}
}

func TestFingerprintTargetCompletionSyncsHostPortServicesBeforeTaskEnd(t *testing.T) {
	t.Parallel()

	for _, testCase := range []struct {
		name        string
		domain      string
		target      string
		portNumber  uint
		observation repository.AssetDomainServiceAssetObservation
		httpAlive   bool
		wantService string
	}{
		{name: "non HTTP", domain: "10.0.0.1:8080", target: "10.0.0.1:8080", portNumber: 8080, observation: repository.AssetDomainServiceAssetObservation{Domain: "10.0.0.1:8080", AppName: "nginx"}, wantService: "nginx"},
		{name: "HTTP", domain: "10.0.0.2:8443", target: "https://10.0.0.2:8443", portNumber: 8443, observation: repository.AssetDomainServiceAssetObservation{Domain: "10.0.0.2:8443", AppName: "nginx"}, httpAlive: true, wantService: "http"},
		{name: "service hinted target", domain: "10.0.0.4:6379", target: "10.0.0.4:6379,redis", portNumber: 6379, observation: repository.AssetDomainServiceAssetObservation{Domain: "10.0.0.4:6379", AppName: "redis"}, wantService: "redis"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			hostPortRepo := &assetHostPortRepositoryStub{staleSignal: make(chan struct{}, 1)}
			svc := &scanTaskService{assetDomainRepository: &assetDomainRepositoryStub{}, assetHostPortRepository: hostPortRepo}
			queue := newAssetDomainServiceAssetQueue(svc)
			queue.RecordCheckedDomains([]string{testCase.domain, "10.0.0.3:9090"})
			if testCase.httpAlive {
				queue.RecordDomainObservations([]repository.AssetDomainObservation{{Domain: testCase.domain}})
			}
			queue.record([]repository.AssetDomainServiceAssetObservation{testCase.observation})
			queue.Enqueue(assetDomainServiceAssetResultEvent{completedTarget: testCase.target})
			select {
			case <-hostPortRepo.staleSignal:
			case <-time.After(3 * time.Second):
				t.Fatal("host port service state was not synced at target completion")
			}
			queue.CloseAndWait()
			if len(hostPortRepo.staleTargets) != 1 || hostPortRepo.staleTargets[0].PortNumber != testCase.portNumber {
				t.Fatalf("stale targets = %+v", hostPortRepo.staleTargets)
			}
			if len(hostPortRepo.staleObserved) != 1 || len(hostPortRepo.staleObserved[0]) != 1 || hostPortRepo.staleObserved[0][0].ServiceName != testCase.wantService {
				t.Fatalf("observed services = %+v, want %s", hostPortRepo.staleObserved, testCase.wantService)
			}
		})
	}
}

func TestAssetDomainServiceAssetQueueStreamsFingerprintObservations(t *testing.T) {
	t.Parallel()

	state := &scanruntime.State{}
	svc := &scanTaskService{
		assetDomainRepository: &assetDomainRepositoryStub{},
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"nginx-detect": {
					ID:       "nginx-detect",
					Name:     "Nginx Detect",
					Tags:     []string{"tech", "nginx", "http"},
					Severity: "info",
				},
			},
		},
	}
	queue := newAssetDomainServiceAssetQueue(svc, state)
	queue.RecordCheckedDomains([]string{"app.example.com:8443"})
	queue.RecordDomainObservations([]repository.AssetDomainObservation{{Domain: "app.example.com:8443"}})
	queue.Enqueue(assetDomainServiceAssetResultEvent{payload: map[string]interface{}{
		"template-id":       "nginx-detect",
		"matched-at":        "https://app.example.com:8443/login",
		"host":              "app.example.com",
		"port":              "8443",
		"matcher-name":      "nginx",
		"extracted-results": []interface{}{"nginx:1.24.0"},
		"info": map[string]interface{}{
			"name": "Nginx Detect",
			"tags": []interface{}{"tech", "nginx", "http"},
		},
	}})
	queue.Enqueue(assetDomainServiceAssetResultEvent{completedTarget: "https://app.example.com:8443"})
	queue.CloseAndWait()
	repo := svc.assetDomainRepository.(*assetDomainRepositoryStub)
	if len(repo.syncServiceAssetObservations) != 1 || len(repo.markServiceAssetObservations) != 1 {
		t.Fatalf("component syncs = %d, stale checks = %d, want result flush before completion", len(repo.syncServiceAssetObservations), len(repo.markServiceAssetObservations))
	}
	if got := repo.markServiceAssetObservations[0]; len(got) != 1 || got[0].AppName != "nginx" {
		t.Fatalf("completed target observations = %+v, want flushed nginx result", got)
	}

	summary := state.SnapshotResultSummary()
	if summary.TechCount != 1 {
		t.Fatalf("TechCount = %d, want one streamed active fingerprint result", summary.TechCount)
	}
	events := state.FrontendEventsBefore(0, 10).Events
	if len(events) == 0 || !strings.Contains(events[len(events)-1].Message, "nginx") {
		t.Fatalf("events = %+v, want streamed nginx fingerprint event", events)
	}
}

func TestAssetDomainFingerprintResultUsesOriginalTargetDomainAfterRedirect(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"openresty-detect": {
					ID:       "openresty-detect",
					Name:     "OpenResty Detect",
					Tags:     []string{"tech", "openresty", "http"},
					Severity: "info",
				},
			},
		},
	}
	resolver := newAssetDomainFingerprintTargetResolver([]assetDomainFingerprintTarget{{
		Input:    "https://security.example.test",
		Domain:   "security.example.test:443",
		FinalURL: "https://login.example.test/login",
	}})

	observations, err := svc.buildAssetDomainServiceAssetsFromPayloadWithResolver(context.Background(), map[string]interface{}{
		"template-id":  "openresty-detect",
		"matched-at":   "https://login.example.test/login",
		"host":         "login.example.test",
		"port":         "443",
		"matcher-name": "openresty",
		"info": map[string]interface{}{
			"name": "OpenResty Detect",
			"tags": []interface{}{"tech", "openresty", "http"},
		},
	}, resolver)
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayloadWithResolver() error = %v", err)
	}
	if len(observations) != 1 {
		t.Fatalf("observations = %+v, want one component", observations)
	}
	if observations[0].Domain != "security.example.test:443" {
		t.Fatalf("observations[0].Domain = %q, want original target endpoint", observations[0].Domain)
	}
}

func TestAssetDomainFingerprintResultPrefersOriginalInputForSharedRedirect(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"openresty-detect": {
					ID:       "openresty-detect",
					Name:     "OpenResty Detect",
					Tags:     []string{"tech", "openresty", "http"},
					Severity: "info",
				},
			},
		},
	}
	resolver := newAssetDomainFingerprintTargetResolver([]assetDomainFingerprintTarget{
		{
			Input:    "https://security.example.test",
			Domain:   "security.example.test:443",
			FinalURL: "https://login.example.test/login",
		},
		{
			Input:    "https://service.example.test",
			Domain:   "service.example.test:443",
			FinalURL: "https://login.example.test/login",
		},
	})

	observations, err := svc.buildAssetDomainServiceAssetsFromPayloadWithResolver(context.Background(), map[string]interface{}{
		"template-id":  "openresty-detect",
		"input":        "https://service.example.test",
		"matched-at":   "https://login.example.test/login",
		"host":         "login.example.test",
		"port":         "443",
		"matcher-name": "openresty",
		"info": map[string]interface{}{
			"name": "OpenResty Detect",
			"tags": []interface{}{"tech", "openresty", "http"},
		},
	}, resolver)
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayloadWithResolver() error = %v", err)
	}
	if len(observations) != 1 {
		t.Fatalf("observations = %+v, want one component", observations)
	}
	if observations[0].Domain != "service.example.test:443" {
		t.Fatalf("observations[0].Domain = %q, want original input endpoint", observations[0].Domain)
	}
}

func TestAssetDomainFingerprintResultInfersPortProtocolFromNetworkType(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"redis-detect": {
					ID:        "redis-detect",
					Name:      "Redis Detect",
					Protocols: []string{"network"},
					Tags:      []string{"tech", "redis"},
					Severity:  "info",
				},
			},
		},
	}

	observations, err := svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), map[string]interface{}{
		"template-id":  "redis-detect",
		"matched-at":   "10.0.100.153:6379",
		"type":         "network",
		"matcher-name": "redis",
		"info": map[string]interface{}{
			"name": "Redis Detect",
			"tags": []interface{}{"tech", "redis"},
		},
	})
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayload() error = %v", err)
	}
	if len(observations) != 1 {
		t.Fatalf("observations = %+v, want one redis component", observations)
	}
	if observations[0].PortProtocol != "tcp" {
		t.Fatalf("PortProtocol = %q, want tcp", observations[0].PortProtocol)
	}
}

func TestAssetDomainFingerprintResultInfersPortProtocolFromTags(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"dcerpc-detect": {
					ID:        "dcerpc-detect",
					Name:      "DCE/RPC protocol detection",
					Protocols: []string{"javascript"},
					Tags:      []string{"network", "dcerpc", "detect", "tcp", "discovery"},
					Severity:  "info",
				},
			},
		},
	}

	observations, err := svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), map[string]interface{}{
		"template-id": "dcerpc-detect",
		"matched-at":  "172.16.19.92:135",
		"type":        "javascript",
		"info": map[string]interface{}{
			"name": "DCE/RPC protocol detection",
			"tags": []interface{}{"network", "dcerpc", "detect", "tcp", "discovery"},
		},
	})
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayload() error = %v", err)
	}
	if len(observations) != 1 || observations[0].AppName != "dcerpc" || observations[0].PortProtocol != "tcp" {
		t.Fatalf("observations = %+v, want dcerpc over tcp", observations)
	}

	_, ports := splitAssetServiceAssetObservations(context.Background(), observations, nil, nil)
	if len(ports) != 1 || ports[0].PortProtocol != "tcp" || ports[0].ServiceName != "dcerpc" {
		t.Fatalf("host port observations = %+v, want dcerpc over tcp", ports)
	}
}

func TestAssetDomainFingerprintPortProtocolTagPriority(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		payload map[string]interface{}
		tags    []string
		want    string
	}{
		{name: "udp tag", payload: map[string]interface{}{"type": "javascript"}, tags: []string{"udp"}, want: "udp"},
		{name: "explicit transport", payload: map[string]interface{}{"type": "javascript", "transport": "tcp"}, tags: []string{"udp"}, want: "tcp"},
		{name: "conflicting tags", payload: map[string]interface{}{"type": "javascript"}, tags: []string{"tcp", "udp"}, want: ""},
		{name: "no transport evidence", payload: map[string]interface{}{"type": "javascript"}, tags: []string{"network"}, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := assetDomainFingerprintPortProtocol(tc.payload, nil, tc.tags, "192.0.2.1:135", "192.0.2.1:135", "dcerpc")
			if got != tc.want {
				t.Fatalf("port protocol = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAssetDomainRsyncFingerprintRetainsTCPThroughHostPortConversion(t *testing.T) {
	t.Parallel()

	for _, port := range []uint{873, 4043, 8730} {
		t.Run(fmt.Sprint(port), func(t *testing.T) {
			t.Parallel()
			svc := &scanTaskService{}
			endpoint := fmt.Sprintf("192.0.2.10:%d", port)
			observations, err := svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), map[string]interface{}{
				"template-id": "rsync-version",
				"matched-at":  endpoint,
				"type":        "javascript",
				"info": map[string]interface{}{
					"name": "Rsync 版本识别（指纹识别）",
					"tags": []interface{}{"js", "network", "rsync", "enum", "discovery", "detect"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(observations) != 1 || observations[0].AppName != "rsync" || observations[0].PortProtocol != "tcp" {
				t.Fatalf("fingerprint observations = %+v, want rsync over tcp", observations)
			}
			_, ports := splitAssetServiceAssetObservations(context.Background(), observations, nil, nil)
			if len(ports) != 1 || ports[0].PortProtocol != "tcp" || ports[0].ServiceName != "rsync" || ports[0].PortNumber != port {
				t.Fatalf("host port observations = %+v, want rsync over tcp on port %d", ports, port)
			}
		})
	}
}

func TestAssetDomainRsyncProtocolFallbackPreservesTransportEvidence(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		component string
		payload   map[string]interface{}
		want      string
	}{
		{name: "case insensitive rsync", component: " Rsync ", payload: map[string]interface{}{"type": "javascript"}, want: "tcp"},
		{name: "explicit transport wins", component: "rsync", payload: map[string]interface{}{"type": "javascript", "transport": "udp"}, want: "udp"},
		{name: "unknown service on rsync port", component: "custom-service", payload: map[string]interface{}{"type": "javascript"}, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := assetDomainFingerprintPortProtocol(tc.payload, nil, []string{"network"}, "192.0.2.10:873", "192.0.2.10:873", tc.component)
			if got != tc.want {
				t.Fatalf("port protocol = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAssetDomainFingerprintVersionIgnoresProductNameFallback(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"apache-detect": {
					ID:       "apache-detect",
					Name:     "Apache Detect",
					Tags:     []string{"tech", "apache"},
					Severity: "info",
				},
			},
		},
	}

	observations, err := svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), map[string]interface{}{
		"template-id":       "apache-detect",
		"matched-at":        "https://www.example.test/",
		"host":              "www.example.test",
		"port":              "443",
		"extracted-results": []interface{}{"Apache"},
		"info": map[string]interface{}{
			"name": "Apache Detect",
			"tags": []interface{}{"tech", "apache"},
		},
	})
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayload() error = %v", err)
	}
	if len(observations) != 1 {
		t.Fatalf("observations = %+v, want one apache component", observations)
	}
	if observations[0].AppName != "apache" || observations[0].AppVersion != "" {
		t.Fatalf("observation = %+v, want apache with empty version", observations[0])
	}

	observations, err = svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), map[string]interface{}{
		"template-id":       "apache-detect",
		"matched-at":        "https://www.example.test/",
		"host":              "www.example.test",
		"port":              "443",
		"extracted-results": []interface{}{"Apache/2.4.57"},
		"info": map[string]interface{}{
			"name": "Apache Detect",
			"tags": []interface{}{"tech", "apache"},
		},
	})
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayload() with version error = %v", err)
	}
	if len(observations) != 1 {
		t.Fatalf("observations with version = %+v, want one apache component", observations)
	}
	if observations[0].AppName != "apache" || observations[0].AppVersion != "2.4.57" {
		t.Fatalf("observation with version = %+v, want apache 2.4.57", observations[0])
	}
}

func TestAssetDomainFingerprintSSHVersionKeepsSoftwareName(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"ssh-server-enumeration": {
					ID:       "ssh-server-enumeration",
					Name:     "SSH 服务识别（指纹识别）",
					Tags:     []string{"js", "ssh", "detect", "network", "discovery"},
					Severity: "info",
				},
			},
		},
	}

	for _, tc := range []struct {
		name      string
		extracted string
		want      string
	}{
		{name: "OpenSSH", extracted: "OpenSSH_7.4", want: "OpenSSH 7.4"},
		{name: "WeOnlyDo", extracted: "WeOnlyDo 2.4.3", want: "WeOnlyDo 2.4.3"},
		{name: "OpenSSH patch", extracted: "OpenSSH_9.2p1", want: "OpenSSH 9.2p1"},
		{name: "no software version", extracted: "", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := map[string]interface{}{
				"template-id": "ssh-server-enumeration",
				"matched-at":  "172.16.72.230:22",
				"type":        "javascript",
				"info": map[string]interface{}{
					"name": "SSH 服务识别（指纹识别）",
					"tags": []interface{}{"js", "ssh", "detect", "network", "discovery"},
				},
			}
			if tc.extracted != "" {
				payload["extracted-results"] = []interface{}{tc.extracted}
			}
			observations, err := svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), payload)
			if err != nil {
				t.Fatalf("buildAssetDomainServiceAssetsFromPayload() error = %v", err)
			}
			wantCount := 1
			if strings.HasPrefix(tc.want, "OpenSSH ") {
				wantCount = 2
			}
			if len(observations) != wantCount || observations[0].AppName != "ssh" || observations[0].AppVersion != tc.want {
				t.Fatalf("observations = %+v, want %d components with ssh version %q", observations, wantCount, tc.want)
			}
			if wantCount == 2 {
				if observations[1].AppName != "openssh" || observations[1].AppVersion != strings.TrimPrefix(tc.want, "OpenSSH ") {
					t.Fatalf("observations = %+v, want openssh software version", observations)
				}
			}
			_, hostPorts := splitAssetServiceAssetObservations(context.Background(), observations, nil, nil)
			if len(hostPorts) != wantCount || hostPorts[0].AppVersion != tc.want {
				t.Fatalf("host ports = %+v, want version %q", hostPorts, tc.want)
			}
			if wantCount == 2 && hostPorts[1].AppVersion != strings.TrimPrefix(tc.want, "OpenSSH ") {
				t.Fatalf("host ports = %+v, want openssh version", hostPorts)
			}
		})
	}
}

func TestAssetDomainFingerprintVersionKeepsZooKeeperBuildVersion(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"zookeeper-detect": {
					ID:       "zookeeper-detect",
					Name:     "Apache ZooKeeper 服务识别（指纹识别）",
					Tags:     []string{"detect", "discovery", "network", "tcp", "zookeeper"},
					Severity: "info",
				},
			},
		},
	}

	observations, err := svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), map[string]interface{}{
		"template-id":       "zookeeper-detect",
		"matched-at":        "10.0.102.81:8181",
		"host":              "10.0.102.81",
		"port":              "8181",
		"extracted-results": []interface{}{"3.4.14-4c25d480e66aadd371de8bd2fd8da255ac140bcf, built on 03/06/2019 16:18 GMT"},
		"info": map[string]interface{}{
			"name": "Apache ZooKeeper 服务识别（指纹识别）",
			"tags": []interface{}{"detect", "discovery", "network", "tcp", "zookeeper"},
		},
	})
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayload() error = %v", err)
	}
	if len(observations) != 1 || observations[0].AppName != "zookeeper" || observations[0].AppVersion != "3.4.14-4c25d480e66aadd371de8bd2fd8da255ac140bcf" {
		t.Fatalf("observations = %+v, want zookeeper with build version", observations)
	}
}

func TestAssetDomainFingerprintJSONVersionFieldUsesDetectedComponent(t *testing.T) {
	t.Parallel()

	svc := &scanTaskService{
		templateRepository: &templateRepositoryStub{
			details: map[string]*dto.TemplateDetail{
				"nacos-version": {
					ID:       "nacos-version",
					Name:     "Nacos 指纹识别",
					Tags:     []string{"detect", "discovery", "nacos", "tech"},
					Severity: "info",
				},
			},
		},
	}

	observations, err := svc.buildAssetDomainServiceAssetsFromPayload(context.Background(), map[string]interface{}{
		"template-id":       "nacos-version",
		"matched-at":        "http://10.0.101.179:8848/nacos/v1/console/server/state?accessToken=&username=",
		"host":              "10.0.101.179",
		"port":              "8848",
		"extracted-results": []interface{}{`"version":"2.1.0-BETA"`},
		"info": map[string]interface{}{
			"name": "Nacos 指纹识别",
			"tags": []interface{}{"detect", "discovery", "nacos", "tech"},
		},
	})
	if err != nil {
		t.Fatalf("buildAssetDomainServiceAssetsFromPayload() error = %v", err)
	}
	if len(observations) != 1 {
		t.Fatalf("observations = %+v, want one nacos component", observations)
	}
	if observations[0].Domain != "10.0.101.179:8848" || observations[0].AppName != "nacos" || observations[0].AppVersion != "2.1.0-BETA" {
		t.Fatalf("observation = %+v, want nacos 2.1.0-BETA", observations[0])
	}
}

func TestStreamAssetDomainFingerprintTemplateResultsRecordsStats(t *testing.T) {
	t.Parallel()

	state := &scanruntime.State{}
	statsTracker := &assetDomainFingerprintTemplateStatsTracker{}
	streamAssetDomainFingerprintTemplateResults(strings.NewReader(strings.Join([]string{
		`{"requests":"3","actual_requests":"2","total":"5","pre_cluster_total":"7","total_known":"1"}`,
		`{"requests":"4","actual_requests":"3","total":"5","pre_cluster_total":"7","total_known":"1"}`,
	}, "\n")), nil, state, statsTracker)

	progress := state.SnapshotProgress()
	if progress.TotalRequests != 5 || progress.Requests != 3 {
		t.Fatalf("progress = %+v, want active fingerprint stats merged", progress)
	}
	if progress.PreClusterTotalRequests != 7 {
		t.Fatalf("PreClusterTotalRequests = %d, want 7", progress.PreClusterTotalRequests)
	}
}

func TestRunAssetDomainFingerprintTemplatesRegistersPauseInterrupt(t *testing.T) {
	rootDir := t.TempDir()
	startedPath := filepath.Join(rootDir, "started")
	interruptedPath := filepath.Join(rootDir, "interrupted")
	script := "#!/bin/sh\n" +
		"touch " + startedPath + "\n" +
		"trap 'touch " + interruptedPath + "; exit 0' INT\n" +
		"while true; do sleep 1; done\n"
	if err := os.WriteFile(filepath.Join(rootDir, "manscan"), []byte(script), 0o755); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runtime := newScanTaskRuntime(nil)
	svc := &scanTaskService{
		rootDir:               rootDir,
		assetDomainRepository: &assetDomainRepositoryStub{},
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.runAssetDomainFingerprintTemplates(ctx, dto.CreateScanTaskRequest{}, []assetDomainFingerprintTarget{{
			Input:  "example.com:443",
			Domain: "example.com:443",
		}}, rootDir, &scanruntime.State{}, runtime, false)
		done <- err
	}()

	waitForTestFile(t, startedPath)
	if _, accepted := runtime.RequestPause(); !accepted {
		t.Fatalf("RequestPause() accepted = false, want true")
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("active fingerprint process did not exit after pause interrupt")
	}
	waitForTestFile(t, interruptedPath)
}

func waitForTestFile(t *testing.T, path string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected file %s to be created", path)
}

type assetDomainRepositoryStub struct {
	missingDomainObservations      [][]repository.AssetDomainObservation
	networkItems                   []repository.AssetDomainNetworkItem
	syncObservationValues          [][]repository.AssetDomainObservation
	syncObservationCheckedDomains  [][]string
	syncServiceAssetObservations   [][]repository.AssetDomainServiceAssetObservation
	syncServiceAssetCheckedDomains [][]string
	markServiceAssetObservations   [][]repository.AssetDomainServiceAssetObservation
	markServiceAssetCheckedDomains [][]string
	markServiceAssetSignal         chan struct{}
}

func (s *assetDomainRepositoryStub) List(context.Context, dto.ListAssetDomainsQuery) (*dto.PageResult[repository.AssetDomainListRecord], error) {
	return &dto.PageResult[repository.AssetDomainListRecord]{}, nil
}

func (s *assetDomainRepositoryStub) EachFiltered(context.Context, dto.ListAssetDomainsQuery, func(repository.AssetDomainExportRecord) error) error {
	return nil
}

func (s *assetDomainRepositoryStub) Detail(context.Context, string) (*repository.AssetDomainDetailRecord, error) {
	return &repository.AssetDomainDetailRecord{}, nil
}

func (s *assetDomainRepositoryStub) UpdateManualNote(context.Context, string, *string) error {
	return nil
}

func (s *assetDomainRepositoryStub) ListNetworkItems(context.Context) ([]repository.AssetDomainNetworkItem, error) {
	return s.networkItems, nil
}

func (s *assetDomainRepositoryStub) SyncObservations(_ context.Context, observations []repository.AssetDomainObservation, checkedDomains []string, _ time.Time) error {
	s.syncObservationValues = append(s.syncObservationValues, append([]repository.AssetDomainObservation(nil), observations...))
	s.syncObservationCheckedDomains = append(s.syncObservationCheckedDomains, append([]string(nil), checkedDomains...))
	return nil
}

func (s *assetDomainRepositoryStub) SyncServiceAssets(_ context.Context, observations []repository.AssetDomainServiceAssetObservation, checkedDomains []string, missingDomains []repository.AssetDomainObservation, _ time.Time) error {
	s.missingDomainObservations = append(s.missingDomainObservations, append([]repository.AssetDomainObservation(nil), missingDomains...))
	s.syncServiceAssetObservations = append(s.syncServiceAssetObservations, append([]repository.AssetDomainServiceAssetObservation(nil), observations...))
	s.syncServiceAssetCheckedDomains = append(s.syncServiceAssetCheckedDomains, append([]string(nil), checkedDomains...))
	return nil
}

func (s *assetDomainRepositoryStub) MarkServiceAssetsInactive(_ context.Context, observations []repository.AssetDomainServiceAssetObservation, checkedDomains []string, _ time.Time) error {
	s.markServiceAssetObservations = append(s.markServiceAssetObservations, append([]repository.AssetDomainServiceAssetObservation(nil), observations...))
	s.markServiceAssetCheckedDomains = append(s.markServiceAssetCheckedDomains, append([]string(nil), checkedDomains...))
	if s.markServiceAssetSignal != nil {
		s.markServiceAssetSignal <- struct{}{}
	}
	return nil
}

type assetHostRepositoryStub struct {
	observationValues [][]repository.AssetHostObservation
}

func (s *assetHostRepositoryStub) List(context.Context, dto.ListAssetHostsQuery) (*dto.PageResult[repository.AssetHostListRecord], error) {
	return &dto.PageResult[repository.AssetHostListRecord]{}, nil
}

func (s *assetHostRepositoryStub) EachFiltered(context.Context, dto.ListAssetHostsQuery, func(repository.AssetHostExportRecord) error) error {
	return nil
}

func (s *assetHostRepositoryStub) Detail(context.Context, string) (*repository.AssetHostDetailRecord, error) {
	return &repository.AssetHostDetailRecord{}, nil
}

func (s *assetHostRepositoryStub) UpdateManualNote(context.Context, string, *string) error {
	return nil
}

func (s *assetHostRepositoryStub) SyncObservations(_ context.Context, observations []repository.AssetHostObservation, _ time.Time) error {
	s.observationValues = append(s.observationValues, append([]repository.AssetHostObservation(nil), observations...))
	return nil
}

type assetHostPortRepositoryStub struct {
	observationValues         [][]repository.AssetHostPortObservation
	inactiveObservationValues [][]repository.AssetHostPortObservation
	staleTargets              []repository.AssetHostPortObservation
	staleObserved             [][]repository.AssetHostPortObservation
	staleSignal               chan struct{}
}

func (s *assetHostPortRepositoryStub) SyncObservations(_ context.Context, observations []repository.AssetHostPortObservation, _ time.Time) error {
	s.observationValues = append(s.observationValues, append([]repository.AssetHostPortObservation(nil), observations...))
	return nil
}

func (s *assetHostPortRepositoryStub) MarkHTTPPortsInactive(_ context.Context, observations []repository.AssetHostPortObservation) error {
	s.inactiveObservationValues = append(s.inactiveObservationValues, append([]repository.AssetHostPortObservation(nil), observations...))
	return nil
}

func (s *assetHostPortRepositoryStub) RecordPassiveObservations(_ context.Context, observations []repository.AssetHostPortObservation, _ time.Time) error {
	return nil
}

func (s *assetHostPortRepositoryStub) MarkServicesInactive(_ context.Context, ipAddress string, portNumber uint, observed []repository.AssetHostPortObservation) error {
	s.staleTargets = append(s.staleTargets, repository.AssetHostPortObservation{IPAddress: ipAddress, PortNumber: portNumber})
	s.staleObserved = append(s.staleObserved, append([]repository.AssetHostPortObservation(nil), observed...))
	if s.staleSignal != nil {
		s.staleSignal <- struct{}{}
	}
	return nil
}

func TestStreamAssetDomainFingerprintTemplateStatsRecordsStderrStats(t *testing.T) {
	t.Parallel()

	state := &scanruntime.State{}
	statsTracker := &assetDomainFingerprintTemplateStatsTracker{}
	streamAssetDomainFingerprintTemplateStats(strings.NewReader(strings.Join([]string{
		`[INF] loading templates`,
		`{"requests":"10","actual_requests":"8","total":"1200","pre_cluster_total":"1500","total_known":"1"}`,
	}, "\n")), state, statsTracker)

	progress := state.SnapshotProgress()
	if progress.TotalRequests != 1200 || progress.Requests != 8 {
		t.Fatalf("progress = %+v, want stderr active fingerprint stats merged", progress)
	}
	if progress.PreClusterTotalRequests != 1500 {
		t.Fatalf("PreClusterTotalRequests = %d, want 1500", progress.PreClusterTotalRequests)
	}
}

func TestStreamAssetDomainFingerprintTemplateStatsRecordsExcludedTarget(t *testing.T) {
	t.Parallel()

	state, err := scanruntime.NewState(432, "task-432", "fingerprint-task", 1, t.TempDir())
	if err != nil {
		t.Fatalf("NewState() error = %v", err)
	}
	defer state.Close()

	streamAssetDomainFingerprintTemplateStats(strings.NewReader("[INF] [禁扫跳过] 目标 \"10.10.10.175:22\" 命中规则 \"10.10.10.175\"\n"), state, nil)
	events := state.EventsSince(0, 10).Events
	if len(events) != 1 || events[0].Type != "target_excluded" || events[0].Level != "info" {
		t.Fatalf("events = %+v, want visible exclusion event", events)
	}
}

func TestAssetDomainFingerprintTemplateStatsCanDeferTotal(t *testing.T) {
	t.Parallel()

	state := &scanruntime.State{}
	statsTracker := &assetDomainFingerprintTemplateStatsTracker{deferTotal: true}
	streamAssetDomainFingerprintTemplateStats(strings.NewReader(
		`{"requests":"4","actual_requests":"3","total":"6","pre_cluster_total":"8","total_known":"1"}`,
	), state, statsTracker)

	progress := state.SnapshotProgress()
	if progress.TotalRequests != 0 || progress.PreClusterTotalRequests != 0 {
		t.Fatalf("progress totals = %d/%d, want deferred active fingerprint totals hidden", progress.TotalRequests, progress.PreClusterTotalRequests)
	}
	if progress.Requests != 3 {
		t.Fatalf("Requests = %d, want active fingerprint actual requests 3", progress.Requests)
	}
	if progress.ProgressStatus != "calculating" {
		t.Fatalf("ProgressStatus = %q, want calculating while active fingerprint total is deferred", progress.ProgressStatus)
	}
}

func TestAssetDomainFingerprintStatsAccumulateAcrossTargetGroups(t *testing.T) {
	t.Parallel()

	state := &scanruntime.State{}
	streamAssetDomainFingerprintTemplateStats(strings.NewReader(
		`{"requests":"4","actual_requests":"3","total":"6","pre_cluster_total":"8","total_known":"1"}`,
	), state, &assetDomainFingerprintTemplateStatsTracker{})
	streamAssetDomainFingerprintTemplateStats(strings.NewReader(
		`{"requests":"2","actual_requests":"2","total":"3","pre_cluster_total":"5","total_known":"1"}`,
	), state, &assetDomainFingerprintTemplateStatsTracker{})

	progress := state.SnapshotProgress()
	if progress.TotalRequests != 9 {
		t.Fatalf("TotalRequests = %d, want alive and non-http target-group totals 9", progress.TotalRequests)
	}
	if progress.Requests != 5 {
		t.Fatalf("Requests = %d, want accumulated fingerprint requests 5", progress.Requests)
	}
	if progress.PreClusterTotalRequests != 13 {
		t.Fatalf("PreClusterTotalRequests = %d, want accumulated fingerprint totals 13", progress.PreClusterTotalRequests)
	}
}

func TestWriteAssetDomainFingerprintCacheUsesSnakeCaseComponents(t *testing.T) {
	t.Parallel()

	cachePath := t.TempDir() + "/fingerprints.json"
	err := writeAssetDomainFingerprintCache(cachePath, []assetDomainFingerprintCacheEntry{
		{
			Target:    "https://app.example.com/",
			Domain:    "app.example.com:443",
			HTTPAlive: true,
			Components: []assetDomainFingerprintCacheComponent{
				{
					Domain:     "app.example.com:443",
					AppName:    "nginx",
					AppVersion: "1.24.0",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("writeAssetDomainFingerprintCache() error = %v", err)
	}

	data, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}
	var payload []map[string]interface{}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	components, ok := payload[0]["components"].([]interface{})
	if !ok || len(components) != 1 {
		t.Fatalf("components = %v, want one component", payload[0]["components"])
	}
	component, ok := components[0].(map[string]interface{})
	if !ok {
		t.Fatalf("component = %v, want object", components[0])
	}
	if component["app_name"] != "nginx" || component["app_version"] != "1.24.0" {
		t.Fatalf("component = %v, want snake_case app fields", component)
	}
	if _, ok := component["AppName"]; ok {
		t.Fatalf("component = %v, must not use Go field names", component)
	}
	if payload[0]["http_alive"] != true {
		t.Fatalf("http_alive = %v, want true", payload[0]["http_alive"])
	}
}
