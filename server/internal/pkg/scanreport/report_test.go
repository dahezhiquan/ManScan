package scanreport

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"image/color"
	"image/png"
	"io"
	"path"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
)

func TestScanReportWordPackageAndUntrustedText(t *testing.T) {
	attack := `</w:t><w:hyperlink r:id="evil">& {{x .Company}}`
	report := dto.ScanReport{
		Title: "示例任务漏洞扫描报告", Company: "度小满科技（北京）有限公司",
		Vulnerabilities: []dto.ScanReportVulnerability{{Name: attack, Description: "first\nsecond\x00", Location: "https://app.example.test/"}, {Name: "第二条漏洞"}},
		Assets:          []dto.ScanReportAsset{{Name: "app.example.test:443"}, {Name: "other.example.test:8443"}},
		AssetRisks:      []dto.ScanReportStatistic{{Name: "高风险", Count: 3, Percentage: "75.00%"}, {Name: "中风险", Count: 1, Percentage: "25.00%"}},
		Severities:      []dto.ScanReportStatistic{{Name: "严重", Count: 1, Percentage: "100.00%"}, {Name: "高危", Count: 0, Percentage: "0.00%"}},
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
	var images int
	for _, part := range archive.File {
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
		if strings.HasPrefix(part.Name, "word/media/") {
			images++
			if _, e := png.Decode(bytes.NewReader(data)); e != nil {
				t.Fatal(e)
			}
		}
	}
	if images != 2 {
		t.Fatalf("report contains %d chart images, want 2", images)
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
	if strings.Contains(document, "右键此处文字") {
		t.Fatal("table of contents placeholder was not replaced")
	}
	if !strings.Contains(document, `<w:p><w:pPr><w:ind w:left="0"/></w:pPr><w:r><w:t>1 综述信息</w:t>`) || strings.Contains(document, `TOC \o "1-4"`) {
		t.Fatal("table of contents entries are not rendered as standalone paragraphs")
	}
	for _, heading := range []string{"1.3.1 漏洞 TOP5", "1.3.2 漏洞风险分布", "1.3.2.1 漏洞风险分布总览"} {
		if strings.Count(document, "<w:t>"+heading+"</w:t>") != 2 {
			t.Errorf("%q must appear in both the directory and body", heading)
		}
	}
	for _, chart := range []struct {
		relation, label, count, share, shade string
	}{
		{"rId11", "中风险", "1", "25.00%", "F29730"},
		{"rId13", "严重", "1", "100.00%", "DC4640"},
	} {
		_, afterPicture, pictureFound := strings.Cut(document, `r:embed="`+chart.relation+`"`)
		legend, _, legendFound := strings.Cut(afterPicture, "</w:tbl>")
		if !pictureFound || !legendFound || !strings.Contains(legend, "图例（风险等级）") || strings.Contains(legend, "暂无可统计") {
			t.Fatalf("missing legend after chart %s", chart.relation)
		}
		var rowFound bool
		for _, row := range strings.Split(legend, "</w:tr>") {
			if strings.Contains(row, "<w:t>"+chart.label+"</w:t>") {
				rowFound = strings.Contains(row, `<w:color w:val="`+chart.shade+`"/>`) &&
					strings.Contains(row, "<w:t>"+chart.count+"</w:t>") &&
					strings.Contains(row, "<w:t>"+chart.share+"</w:t>")
			}
		}
		if !rowFound {
			t.Errorf("%s legend row does not match the chart series for %s", chart.relation, chart.label)
		}
	}
	for _, unwanted := range []string{"duxiaoman.com", "CT-638", "2026-11-25", "Cookie HTTPOnly", "pwn magic", "{{range", "{{报告名称}}", "漏洞类型 TOP5", "media/chart1.png", "1.3.3 漏洞风险分布"} {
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

func TestScanReportChartShowsRankedComparison(t *testing.T) {
	var output bytes.Buffer
	rows := []dto.ScanReportStatistic{{Name: "第一类", Count: 8}, {Name: "第二类", Count: 4}}
	if err := writeChart(&output, rows); err != nil {
		t.Fatal(err)
	}
	chart, err := png.Decode(bytes.NewReader(output.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if got := chart.At(500, 60); got != (color.RGBA{220, 70, 64, 255}) {
		t.Fatalf("top ranked bar color = %v", got)
	}
	if got := chart.At(940, 60); got != (color.RGBA{255, 255, 255, 255}) {
		t.Fatalf("top ranked bar track = %v", got)
	}
	if got := chart.At(700, 118); got != (color.RGBA{242, 151, 48, 255}) {
		t.Fatalf("second ranked bar color = %v", got)
	}
}
