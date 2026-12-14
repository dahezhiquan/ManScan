package service

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"gorm.io/gorm"
)

// Unrelated scan tests use this stub without any report findings.
func (s *scanTaskRepositoryStub) ListReportFindings(context.Context, int64) ([]repository.ScanReportFinding, error) {
	return nil, nil
}

type reportRepositoryStub struct {
	repository.ScanTaskRepository
	task     *entity.ScanTask
	findings []repository.ScanReportFinding
	err      error
}

func (s reportRepositoryStub) FindByID(context.Context, int64) (*entity.ScanTask, error) {
	if s.task == nil {
		return nil, gorm.ErrRecordNotFound
	}
	return s.task, nil
}
func (s reportRepositoryStub) ListReportFindings(context.Context, int64) ([]repository.ScanReportFinding, error) {
	return s.findings, s.err
}
func (s reportRepositoryStub) FindResultByTaskID(context.Context, int64) (*entity.ScanTaskResult, error) {
	return nil, gorm.ErrRecordNotFound
}

func TestScanReportAggregatesCurrentFindings(t *testing.T) {
	endpoint, path := "app.example.test:443", "https://app.example.test/a"
	now := time.Date(2026, 12, 14, 1, 2, 3, 0, time.UTC)
	rows := []repository.ScanReportFinding{
		{Vulnerability: entity.Vulnerability{ID: 1, TemplateID: "template-1", VulnerabilityName: "示例漏洞", Severity: "high", AssetEndpoint: &endpoint, AssetPath: &path}, AssetOS: "ExampleOS"},
		{Vulnerability: entity.Vulnerability{ID: 2, TemplateID: "template-1", VulnerabilityName: "示例漏洞", Severity: "high", AssetEndpoint: &endpoint, AssetPath: &path}, AssetOS: "ExampleOS"},
		{Vulnerability: entity.Vulnerability{ID: 3, TemplateID: "template-2", VulnerabilityName: "未知风险", Severity: "custom"}},
	}
	r := buildScanReport(&entity.ScanTask{Name: "示例任务", StartedAt: &now}, rows, now.Add(time.Minute))
	if r.Title != "示例任务漏洞扫描报告" || r.Company != "度小满科技（北京）有限公司" || r.Totals.Total != 3 || r.Totals.High != 2 || r.Totals.Unknown != 1 {
		t.Fatalf("wrong report: %+v", r)
	}
	if len(r.Assets) != 2 || len(r.Vulnerabilities) != 3 || r.TopVulnerabilities[0].Count != 2 {
		t.Fatalf("incorrect aggregation: %+v", r)
	}
	if r.Duration != "00:01:00" || r.StartedAt != "2026-12-14 09:02:03" || r.Risk != "高风险" {
		t.Fatalf("incorrect metadata: %+v", r)
	}
	if r.Assets[0].URLCount != 1 {
		t.Fatalf("URL deduplication: %+v", r.Assets)
	}
}

func TestScanReportExportEmptyAndErrors(t *testing.T) {
	repo := reportRepositoryStub{task: &entity.ScanTask{ID: 1, Name: "空任务", Status: "pending"}}
	s := &scanTaskService{repository: repo, rootDir: t.TempDir(), runtimeDir: t.TempDir()}
	var output bytes.Buffer
	name, err := s.ExportReport(context.Background(), 1, &output)
	if err != nil {
		t.Fatal(err)
	}
	if name != "空任务漏洞扫描报告.docx" {
		t.Fatalf("filename %s", name)
	}
	z, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var document string
	for _, part := range z.File {
		if part.Name == "word/document.xml" {
			r, e := part.Open()
			if e != nil {
				t.Fatal(e)
			}
			data, e := io.ReadAll(r)
			closeErr := r.Close()
			if e != nil || closeErr != nil {
				t.Fatalf("read %v close %v", e, closeErr)
			}
			document = string(data)
		}
	}
	if !strings.Contains(document, "当前任务无符合导出条件的漏洞") {
		t.Fatal("empty state missing")
	}
	repo.err = errors.New("database failure")
	s.repository = repo
	output.Reset()
	if _, err = s.ExportReport(context.Background(), 1, &output); err == nil || output.Len() != 0 {
		t.Fatal("query failure produced a report")
	}
	repo.task = nil
	s.repository = repo
	if _, err = s.ExportReport(context.Background(), 1, &output); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing task: %v", err)
	}
}

func TestScanReportTypeDistributionIncludesRemainder(t *testing.T) {
	var findings []repository.ScanReportFinding
	for i := 0; i < 8; i++ {
		tags := fmt.Sprintf(`["category-%d"]`, i)
		findings = append(findings, repository.ScanReportFinding{Vulnerability: entity.Vulnerability{ID: int64(i + 1), Tags: &tags}})
	}
	report := buildScanReport(&entity.ScanTask{Name: "类型分布测试"}, findings, time.Now())
	if len(report.Types) != 6 || report.Types[5].Name != "其他" || report.Types[5].Count != 3 {
		t.Fatalf("type remainder: %+v", report.Types)
	}
	total := 0
	for _, row := range report.Types {
		total += row.Count
	}
	if total != report.Totals.Total {
		t.Fatalf("chart total %d, report total %d", total, report.Totals.Total)
	}
}
