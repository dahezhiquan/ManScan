package job_handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
)

type avdRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f avdRoundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestAVDClientReportsProcessedListPages(t *testing.T) {
	client := NewAVDClient(0, 3)
	client.httpClient.Transport = avdRoundTripperFunc(func(request *http.Request) (*http.Response, error) {
		body := `<table><tbody><tr><td><a href="/detail?id=AVD-2026-1">AVD-2026-1</a></td><td>Has CVE CVE-2026-10</td><td>type</td><td>2026-01-01</td><td><button title="CVE-2026-10">CVE</button></td></tr></tbody></table>`
		if request.URL.Path == "/detail" {
			body = `<h5 class="header__title"><span class="header__title__text">Example</span></h5><div class="metric"><p class="metric-label">CVE编号</p><div class="metric-value">CVE-2026-10</div></div>`
		} else if request.URL.Query().Get("page") == "2" {
			body = `<html><body>阿里云漏洞库<table><tbody></tbody></table></body></html>`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})
	var updates []struct {
		current int64
		total   int64
		message string
	}
	client.progress = func(_ context.Context, current, total int64, _, message string) error {
		updates = append(updates, struct {
			current int64
			total   int64
			message string
		}{current: current, total: total, message: message})
		return nil
	}

	collection, err := client.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(collection.Errors) != 0 || len(collection.Vulnerabilities) != 1 {
		t.Fatalf("collection = %+v", collection)
	}
	if len(updates) != 2 {
		t.Fatalf("progress update count = %d, want 2", len(updates))
	}
	for index, wantCurrent := range []int64{1, 2} {
		if updates[index].current != wantCurrent || updates[index].total != 3 {
			t.Errorf("progress[%d] = %d/%d, want %d/3", index, updates[index].current, updates[index].total, wantCurrent)
		}
	}
	if !strings.Contains(updates[1].message, "未发现更多条目") {
		t.Errorf("terminal-page message = %q", updates[1].message)
	}
}

func TestAVDClientIncrementalStopsAfterExistingFirstPage(t *testing.T) {
	client := NewAVDClient(0, 3)
	requests := 0
	client.httpClient.Transport = avdRoundTripperFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		body := `<table><tbody><tr><td><a href="/detail?id=AVD-2026-2">AVD-2026-2</a></td><td>No CVE vuln</td><td>type</td><td>2026-02-01</td><td><button title="无CVE">CVE</button></td></tr></tbody></table>`
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	})
	collection, err := client.CollectWithPageStop(context.Background(), func(_ context.Context, items []AVDListItem) (bool, error) {
		return len(items) == 1 && items[0].VulnerabilityID == "AVD-2026-2", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if requests != 1 || collection.ListPages != 1 || collection.CandidateCount != 1 {
		t.Fatalf("requests=%d collection=%+v; expected stop before details and later pages", requests, collection)
	}
}

type avdRecordingRepository struct {
	vulnxRepositoryStub
	records []*repository.VulnerabilityIntelligenceBundle
}

func (r *avdRecordingRepository) UpsertAVD(_ context.Context, bundle *repository.VulnerabilityIntelligenceBundle) error {
	r.records = append(r.records, bundle)
	return nil
}

func TestAVDHandlerRejectsEmptyFirstPage(t *testing.T) {
	for _, mode := range []string{"full", "incremental"} {
		t.Run(mode, func(t *testing.T) {
			repo := &avdRecordingRepository{}
			handler := NewAliyunAVDUpdateHandler(t.TempDir(), repo)
			path := avdOutputPath(handler.rootDir)
			if err := writeAVDCollection(path, &AVDCollection{ListPages: 1, ListedCount: 30}); err != nil {
				t.Fatal(err)
			}
			handler.clientFn = func(time.Duration, int) *AVDClient {
				client := NewAVDClient(0, 2)
				client.httpClient.Transport = avdRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
					body := `阿里云漏洞库<table><tbody></tbody></table>`
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
				})
				return client
			}
			execute := handler.Execute
			if mode == "incremental" {
				execute = handler.ExecuteIncremental
			}
			err := execute(context.Background(), entity.ScheduledJob{ConfigJSON: "{}"}, entity.ScheduledJobRun{}, nil)
			if err == nil || !strings.Contains(err.Error(), "第 1 页") {
				t.Fatalf("expected first page failure, got %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var previous AVDCollection
			if err := json.Unmarshal(data, &previous); err != nil {
				t.Fatal(err)
			}
			if len(repo.records) != 0 || previous.ListedCount != 30 {
				t.Fatal("empty first page changed stored data")
			}
		})
	}
}

func TestParseAVDListRejectsUnexpectedPages(t *testing.T) {
	for name, body := range map[string]string{
		"verification": `<title>滑动验证页面</title><h1>访问验证</h1>`,
		"shell":        `<title>阿里云漏洞库</title><div id="app"></div>`,
		"invalid row":  `阿里云漏洞库<table><tbody><tr><td>未知结构</td></tr></tbody></table>`,
		"error":        `阿里云漏洞库 请求错误<table><tbody></tbody></table>`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseAVDList([]byte(body)); err == nil {
				t.Fatal("unexpected page accepted as end of list")
			}
		})
	}
}

func TestAVDClientStopsOnAccessVerification(t *testing.T) {
	for _, tc := range []struct {
		name         string
		page         string
		wantRequests int
	}{
		{"list", `<title>滑动验证页面</title><script>var renderData = {}</script>`, 1},
		{"detail", `<h1>访问验证</h1><div>请按住滑块，拖动到最右边</div>`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := NewAVDClient(0, 3)
			requests := 0
			client.httpClient.Transport = avdRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				body := tc.page
				if tc.name == "detail" && requests == 1 {
					body = `<table><tbody>
<tr><td><a href="/detail?id=AVD-2026-1">AVD-2026-1</a></td><td>Example A</td><td>type</td><td>2026-01-01</td><td></td></tr>
<tr><td><a href="/detail?id=AVD-2026-2">AVD-2026-2</a></td><td>Example B</td><td>type</td><td>2026-01-02</td><td></td></tr>
</tbody></table>`
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
			})
			_, err := client.Collect(context.Background())
			if !errors.Is(err, errAVDVerificationRequired) || requests != tc.wantRequests {
				t.Fatalf("requests=%d, err=%v, expected verification failure after %d requests", requests, err, tc.wantRequests)
			}
		})
	}
}

func TestAVDHandlerIncrementalStopsOnlyCompositeRun(t *testing.T) {
	repo := &avdRecordingRepository{vulnxRepositoryStub: vulnxRepositoryStub{existing: map[string]struct{}{"AVD-2026-1": {}, "AVD-2026-2": {}}}}
	handler := NewAliyunAVDUpdateHandler(t.TempDir(), repo)
	requests := 0
	handler.clientFn = func(delay time.Duration, maxPages int) *AVDClient {
		client := NewAVDClient(0, maxPages)
		client.httpClient.Transport = avdRoundTripperFunc(func(request *http.Request) (*http.Response, error) {
			requests++
			body := `<table><tbody>
<tr><td><a href="/detail?id=AVD-2026-1">AVD-2026-1</a></td><td>Has CVE CVE-2026-10</td><td>type</td><td>2026-02-01</td><td><button title="CVE-2026-10">CVE</button></td></tr>
<tr><td><a href="/detail?id=AVD-2026-2">AVD-2026-2</a></td><td>No CVE vuln</td><td>type</td><td>2026-02-01</td><td><button title="无CVE">CVE</button></td></tr>
</tbody></table>`
			if request.URL.Query().Get("page") == "2" {
				body = `<html><body>阿里云漏洞库<table><tbody></tbody></table></body></html>`
			} else if request.URL.Path == "/detail" {
				body = `<h5 class="header__title"><span class="header__title__text">Example</span></h5>`
				if request.URL.Query().Get("id") == "AVD-2026-1" {
					body += `<div class="metric"><p class="metric-label">CVE编号</p><div class="metric-value">CVE-2026-10</div></div>`
				}
			}
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
		})
		return client
	}
	job := entity.ScheduledJob{ConfigJSON: "{}"}
	if err := handler.ExecuteIncremental(context.Background(), job, entity.ScheduledJobRun{}, nil); err != nil {
		t.Fatal(err)
	}
	if requests != 1 || len(repo.records) != 0 {
		t.Fatalf("incremental requests = %d, records = %d, want only first list page", requests, len(repo.records))
	}
	assertRecords := func() {
		t.Helper()
		if requests != 4 || len(repo.records) != 2 {
			t.Fatalf("requests=%d records=%d, want 2 list pages and 2 details/records", requests, len(repo.records))
		}
		for index, id := range []string{"AVD-2026-1", "AVD-2026-2"} {
			if record := repo.records[index].Record; record.Source != "avd" || record.VulnerabilityID != id {
				t.Fatalf("record identity = %+v, want avd/%s", record, id)
			}
		}
		data, err := os.ReadFile(avdOutputPath(handler.rootDir))
		if err != nil {
			t.Fatal(err)
		}
		var collection AVDCollection
		if err := json.Unmarshal(data, &collection); err != nil {
			t.Fatal(err)
		}
		if collection.CandidateCount != 2 || len(collection.Errors) != 0 || len(collection.Vulnerabilities) != 2 || collection.Vulnerabilities[0].CVE != "CVE-2026-10" {
			t.Fatalf("output = %+v", collection)
		}
	}
	requests = 0
	if err := handler.Execute(context.Background(), job, entity.ScheduledJobRun{}, nil); err != nil {
		t.Fatal(err)
	}
	assertRecords()
	// A new CVE-associated AVD ID must prevent early stopping even if all no-CVE IDs exist.
	delete(repo.existing, "AVD-2026-1")
	requests, repo.records = 0, nil
	if err := handler.ExecuteIncremental(context.Background(), job, entity.ScheduledJobRun{}, nil); err != nil {
		t.Fatal(err)
	}
	assertRecords()
}

func TestParseAVDListIncludesAllCVEStatuses(t *testing.T) {
	page := []byte(`<table><tbody>
<tr><td><a href="/detail?id=AVD-2026-1">AVD-2026-1</a></td><td>Has CVE CVE-2026-10</td><td>CWE-1</td><td>2026-01-01</td><td><button title="CVE-2026-10">CVE</button></td></tr>
<tr><td><a href="/detail?id=AVD-2026-2">AVD-2026-2</a></td><td>No CVE vuln</td><td>未定义</td><td>2026-02-01</td><td><button title="无CVE">CVE</button><button title="POC 已公开">PoC</button></td></tr>
</tbody></table>`)
	items, err := parseAVDList(page)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].VulnerabilityID != "AVD-2026-1" || items[1].VulnerabilityID != "AVD-2026-2" {
		t.Fatalf("parsed list items = %+v", items)
	}
	if items[1].DetailURL != aliyunAVDBaseURL+"/detail?id=AVD-2026-2" || len(items[1].Statuses) != 2 {
		t.Fatalf("no-CVE item = %+v", items[1])
	}
}

func TestParseAVDDetailCapturesRiskAndAffectedSoftware(t *testing.T) {
	body := []byte(`<h5 class="header__title"><span class="badge btn-warning">高危</span><span class="header__title__text">Example</span></h5>
<div class="metric"><p class="metric-label">CVE编号</p><div class="metric-value">暂无</div></div>
<div class="metric"><p class="metric-label">披露时间</p><div class="metric-value">2026-02-01</div></div>
<h6>漏洞描述</h6><div>description</div><h6>解决建议</h6><div>upgrade</div>
<div class="reference"><table><tbody><tr><td><a href="https://example.test/advisory">ref</a></td></tr></tbody></table></div>
<div class="cvss-breakdown__score">8.2</div><li class="cvss-breakdown__item"><div class="cvss-breakdown__title">攻击路径</div><div class="cvss-breakdown__desc">远程</div></li>
<h6>受影响软件情况</h6><div><table><tbody><tr><td class="bg-light">系统</td><td class="bg-light">vendor</td><td class="bg-light">product</td><td class="bg-light">*</td><td class="bg-light">Up to 1.0</td></tr></tbody></table></div>
<div class="card--sidebar"><div class="card__content">阿里云安全产品覆盖情况</div><div><button title="已支持">云安全中心</button><button class="disabled">WAF</button></div></div>`)
	item := AVDListItem{VulnerabilityID: "AVD-2026-2", Title: "Example", DetailURL: aliyunAVDBaseURL + "/detail?id=AVD-2026-2"}
	vuln, err := parseAVDDetail(body, item)
	if err != nil {
		t.Fatal(err)
	}
	if vuln.Severity != "高危" || vuln.Disclosure != "2026-02-01" || vuln.Description != "description" || vuln.Remediation != "upgrade" {
		t.Fatalf("vulnerability fields = %+v", vuln)
	}
	if vuln.AliyunScore == nil || *vuln.AliyunScore != 8.2 || vuln.RiskMetrics.AttackPath != "远程" || len(vuln.References) != 1 || len(vuln.AffectedSoftware) != 1 || len(vuln.SecurityCoverage) != 2 || !vuln.SecurityCoverage[0].Supported || vuln.SecurityCoverage[1].Supported {
		t.Fatalf("extended fields = %+v", vuln)
	}
}

func TestParseAVDDetailAllowsCVEWithNoCVEListStatus(t *testing.T) {
	for _, cve := range []string{"", "暂无", "CVE-2026-1234"} {
		t.Run(cve, func(t *testing.T) {
			body := []byte(`<h5 class="header__title"><span class="header__title__text">Example</span></h5><div class="metric"><p class="metric-label">CVE编号</p><div class="metric-value">` + cve + `</div></div>`)
			vuln, err := parseAVDDetail(body, AVDListItem{VulnerabilityID: "AVD-2026-2", Statuses: []string{"无CVE"}})
			if err != nil {
				t.Fatal(err)
			}
			wantCVE := ""
			if cve == "CVE-2026-1234" {
				wantCVE = cve
			}
			if vuln.VulnerabilityID != "AVD-2026-2" || vuln.CVE != wantCVE {
				t.Fatalf("detail = %+v", vuln)
			}
		})
	}
}

func TestAVDHandlerWritesOutputWithoutDatabase(t *testing.T) {
	root := t.TempDir()
	collection := &AVDCollection{FetchedAt: time.Now(), ListPages: 1, ListedCount: 1, CandidateCount: 1, Vulnerabilities: []AVDVulnerability{{VulnerabilityID: "AVD-2026-2", Title: "Example", References: []string{"https://example.test"}}}}
	path := avdOutputPath(root)
	if err := writeAVDCollection(path, collection); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded AVDCollection
	if err := json.Unmarshal(data, &decoded); err != nil || len(decoded.Vulnerabilities) != 1 {
		t.Fatalf("decoded output = %+v, err = %v", decoded, err)
	}
	if strings.Contains(string(data), "manscan_vulnerability_intelligence_records") {
		t.Fatal("output unexpectedly references a database table")
	}
}

func TestAVDBundleUsesConfirmedFieldMapping(t *testing.T) {
	score := 8.3
	bundle, err := avdVulnerabilityBundle(&AVDVulnerability{
		VulnerabilityID: "AVD-2026-1911719",
		CVE:             "CVE-2026-1234",
		Title:           "Redis blocked-client 远程代码执行漏洞",
		Severity:        "高危",
		ExploitStatus:   "POC 已公开",
		PatchStatus:     "官方补丁",
		Disclosure:      "2026-08-19",
		Description:     "漏洞描述",
		Remediation:     "解决建议",
		References:      []string{"https://example.test/advisory"},
		AliyunScore:     &score,
	})
	if err != nil {
		t.Fatal(err)
	}
	record := bundle.Record
	if record.Source != "avd" || record.VulnerabilityID != "AVD-2026-1911719" || record.Severity == nil || *record.Severity != "high" || record.IsPOC == nil || !*record.IsPOC {
		t.Fatalf("mapped record = %+v", record)
	}
	if record.Category == nil || *record.Category != "cve" || record.CreatedAt == nil || record.CreatedAt.Format("2006-01-02") != "2026-08-19" || record.UpdatedAt != nil || record.VulnerabilityImpact != nil {
		t.Fatalf("record timestamps/impact = %+v", record)
	}
	if record.CVSSScore == nil || *record.CVSSScore != score || len(bundle.Articles) != 1 || bundle.Articles[0].Source == nil || *bundle.Articles[0].Source != "avd" || bundle.Articles[0].URL != "https://example.test/advisory" || bundle.Articles[0].AddedAt != nil {
		t.Fatalf("mapped articles/score = %+v / %+v", bundle.Articles, record.CVSSScore)
	}
	if len(bundle.Components) != 0 || len(bundle.POCs) != 0 || len(bundle.ShodanItems) != 0 {
		t.Fatalf("unexpected related tables mapped: %+v", bundle)
	}
}

func TestAVDBundleAllowsMissingNullableDisclosureTime(t *testing.T) {
	bundle, err := avdVulnerabilityBundle(&AVDVulnerability{VulnerabilityID: "AVD-2026-1911719", Title: "Vulnerability"})
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Record.CreatedAt != nil || bundle.Record.UpdatedAt != nil {
		t.Fatalf("record timestamps = created:%v updated:%v, want nil", bundle.Record.CreatedAt, bundle.Record.UpdatedAt)
	}
}

func TestAVDSeverityValues(t *testing.T) {
	for input, want := range map[string]string{"严重": "critical", "高危": "high", "低危": "low", "中危": "medium", "other": "none"} {
		if got := avdSeverity(input); got != want {
			t.Errorf("avdSeverity(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestAVDURLValidationRejectsUntrustedHosts(t *testing.T) {
	for _, raw := range []string{"http://avd.aliyun.com/high-risk/list", "https://example.com/", "https://avd.aliyun.com.evil.test/"} {
		u, err := resolveAVDURL(raw)
		if err == nil || u != "" {
			t.Fatalf("resolveAVDURL(%q) = %q, %v; expected rejection", raw, u, err)
		}
	}
}
