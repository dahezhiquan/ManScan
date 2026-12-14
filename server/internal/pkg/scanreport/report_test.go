package scanreport

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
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
			if _, e := png.Decode(bytes.NewReader(data)); e != nil {
				t.Fatal(e)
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
	for _, want := range []string{"&lt;/w:t&gt;", "{{x .Company}}", "第二条漏洞", "other.example.test:8443", "<w:br/>"} {
		if !strings.Contains(document, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, unwanted := range []string{"duxiaoman.com", "CT-638", "2026-11-25", "Cookie HTTPOnly", "pwn magic", "{{range", "{{报告名称}}"} {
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
