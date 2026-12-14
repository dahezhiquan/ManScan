package scanreport

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"path"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
)

func TestScanReportWordPackageAndUntrustedText(t *testing.T) {
	attack := `</w:t><w:hyperlink r:id="evil">& {{x .Company}}`
	report := dto.ScanReport{
		Title: "示例任务漏洞扫描报告", Company: "度小满科技（北京）有限公司", EvaluatedAt: "2026-12-14 17:00:00",
		Vulnerabilities: []dto.ScanReportVulnerability{
			{Name: attack, Description: "first\nsecond\x00", Location: "https://app.example.test/"},
			{Name: "第二条漏洞", Location: "https://other.example.test/example"},
		},
		Assets:     []dto.ScanReportAsset{{Name: "app.example.test:443"}, {Name: "other.example.test:8443"}},
		AssetRisks: []dto.ScanReportStatistic{{Name: "高风险", Count: 3, Percentage: "75.00%"}, {Name: "中风险", Count: 1, Percentage: "25.00%"}},
		Severities: []dto.ScanReportStatistic{{Name: "严重", Count: 1, Percentage: "100.00%"}, {Name: "高危", Count: 0, Percentage: "0.00%"}},
		Totals:     dto.ScanReportCounts{Total: 1},
	}
	var output bytes.Buffer
	if err := Write(context.Background(), &output, report); err != nil {
		t.Fatal(err)
	}
	archive, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
	if err != nil {
		t.Fatal(err)
	}
	parts := make(map[string][]byte)
	for _, part := range archive.File {
		if strings.HasPrefix(part.Name, "word/media/") || strings.HasPrefix(part.Name, "word/charts/") {
			t.Errorf("unexpected chart resource %s", part.Name)
		}
		r, e := part.Open()
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(r)
		closeErr := r.Close()
		if e != nil || closeErr != nil {
			t.Fatalf("read %v close %v", e, closeErr)
		}
		parts[part.Name] = data
		if strings.HasSuffix(part.Name, ".xml") || strings.HasSuffix(part.Name, ".rels") {
			decoder := xml.NewDecoder(bytes.NewReader(data))
			for {
				_, e := decoder.Token()
				if e == io.EOF {
					break
				}
				if e != nil {
					t.Fatalf("%s invalid XML: %v", part.Name, e)
				}
			}
		}
	}
	for name, data := range parts {
		if !strings.HasSuffix(name, ".rels") {
			continue
		}
		var rels struct {
			Items []struct {
				Target string `xml:"Target,attr"`
				Mode   string `xml:"TargetMode,attr"`
			} `xml:"Relationship"`
		}
		if err := xml.Unmarshal(data, &rels); err != nil {
			t.Fatal(err)
		}
		for _, rel := range rels.Items {
			if rel.Mode == "External" {
				t.Fatal("unexpected external relationship")
			}
			target := path.Clean(path.Join(path.Dir(path.Dir(name)), rel.Target))
			if _, ok := parts[target]; !ok {
				t.Fatalf("broken relationship %s to %s", name, target)
			}
		}
	}
	document := string(parts["word/document.xml"])
	if strings.Contains(document, attack) || strings.Contains(document, "<w:hyperlink") {
		t.Fatal("finding text injected XML")
	}
	for _, want := range []string{"&lt;/w:t&gt;", "{{x .Company}}", "第二条漏洞", "other.example.test:8443", "2 资产探测结果", "4.1 目标风险等级评判标准", "<w:br/>"} {
		if !strings.Contains(document, want) {
			t.Errorf("missing %q", want)
		}
	}
	cover, body, found := strings.Cut(document, "<w:t>1 综述信息</w:t>")
	title := strings.Index(cover, "<w:t>"+report.Title+"</w:t>")
	company := strings.Index(cover, "<w:t>"+report.Company+"</w:t>")
	evaluated := strings.Index(cover, "<w:t>评估时间："+report.EvaluatedAt+"</w:t>")
	if !found || title < 0 || company <= title || evaluated <= company || strings.Count(cover, "<w:sectPr>") != 1 ||
		!strings.Contains(cover, `<w:type w:val="nextPage"/>`) || strings.Contains(body, "评估时间："+report.EvaluatedAt) {
		t.Fatal("expected title, company and date on one cover section before the report body")
	}
	for _, table := range []struct{ heading, label, percentage string }{
		{"1.2.1 资产风险分布", "中风险", "25.00%"},
		{"1.3.2.1 漏洞风险分布总览", "严重", "100.00%"},
	} {
		_, section, headingFound := strings.Cut(body, "<w:t>"+table.heading+"</w:t>")
		stats, _, tableFound := strings.Cut(section, "</w:tbl>")
		for _, value := range []string{"风险等级", table.label, table.percentage} {
			if !headingFound || !tableFound || !strings.Contains(stats, "<w:t>"+value+"</w:t>") {
				t.Errorf("statistics table %s missing %q", table.heading, value)
			}
		}
	}
	var locations []string
	for _, table := range strings.Split(body, "</w:tbl>") {
		if _, locationRow, ok := strings.Cut(table, "<w:t>漏洞位置</w:t>"); ok {
			locations = append(locations, locationRow)
		}
	}
	if len(locations) != len(report.Vulnerabilities) {
		t.Fatalf("location rows = %d, want %d", len(locations), len(report.Vulnerabilities))
	}
	for i, finding := range report.Vulnerabilities {
		if !strings.Contains(locations[i], "<w:t>"+finding.Location+"</w:t>") {
			t.Errorf("location missing inside detail table %d", i+1)
		}
	}
	for _, unwanted := range []string{"duxiaoman.com", "CT-638", "2026-11-25", "Cookie HTTPOnly", "pwn magic", "{{range", "{{报告名称}}", "漏洞类型 TOP5", "<w:t>目录</w:t>", "<w:drawing>", "图例（风险等级）", "<w:t>漏洞位置："} {
		for name, data := range parts {
			if strings.Contains(string(data), unwanted) {
				t.Errorf("%s contains stale content %q", name, unwanted)
			}
		}
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, errors.New("write failure") }

func TestScanReportPropagatesCancellationAndWriteFailure(t *testing.T) {
	if err := Write(context.Background(), failedWriter{}, dto.ScanReport{}); err == nil {
		t.Fatal("write error ignored")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Write(ctx, io.Discard, dto.ScanReport{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
