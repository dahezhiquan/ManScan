package service

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/scanreport"
	"ManScan/server/internal/repository"
)

// ExportReport renders the task's current, non-fixed, non-false-positive findings.
func (s *scanTaskService) ExportReport(ctx context.Context, taskID int64, output io.Writer) (string, error) {
	task, err := s.repository.FindByID(ctx, taskID)
	if err != nil {
		return "", err
	}
	findings, err := s.repository.ListReportFindings(ctx, taskID)
	if err != nil {
		return "", err
	}
	result, err := s.findTaskResult(ctx, taskID)
	if err != nil {
		return "", err
	}
	report := buildScanReport(task, findings, time.Now())
	progress := s.getProgress(ctx, taskID, task.Status)
	if result != nil {
		report.Requests = strconv.FormatInt(result.RealRequests, 10)
		report.AliveSummary = fmt.Sprintf("未记录 / %d", result.TargetCount)
	}
	if progress.AliveHosts != nil {
		total := progress.Hosts
		if result != nil && int64(result.TargetCount) > total {
			total = int64(result.TargetCount)
		}
		if progress.UnresponsiveHosts != nil && *progress.AliveHosts+*progress.UnresponsiveHosts > total {
			total = *progress.AliveHosts + *progress.UnresponsiveHosts
		}
		if total < *progress.AliveHosts {
			report.AliveSummary = fmt.Sprintf("%d / 未记录", *progress.AliveHosts)
		} else {
			report.AliveSummary = fmt.Sprintf("%d / %d", *progress.AliveHosts, total)
		}
		report.VulnerabilitySummary = fmt.Sprintf("%d / %d", len(findings), *progress.AliveHosts)
	}
	if progress.Requests > 0 {
		report.Requests = strconv.FormatInt(progress.Requests, 10)
	}
	if err := scanreport.Write(ctx, output, report); err != nil {
		if s.logger != nil {
			s.logger.Error("export scan report failed", "task_id", taskID, "error", err)
		}
		return "", err
	}
	if s.logger != nil {
		s.logger.Info("scan report exported", "task_id", taskID, "findings", len(findings))
	}
	return report.Title + ".docx", nil
}

func buildScanReport(task *entity.ScanTask, findings []repository.ScanReportFinding, now time.Time) dto.ScanReport {
	report := dto.ScanReport{
		Title: task.Name + "漏洞扫描报告", Company: "度小满科技（北京）有限公司",
		TaskName: task.Name, EvaluatedAt: reportTime(&now), Strategy: reportValue(derefString(task.ScanStrategy)),
		StartedAt: reportTime(task.StartedAt), FinishedAt: reportTime(task.FinishedAt),
		Duration: "未记录", AliveSummary: "未记录", Requests: "未记录", URLCount: "未记录",
		VulnerabilitySummary: fmt.Sprintf("%d / 未记录", len(findings)), Risk: "无风险",
		Scope: "本报告展示最近由本任务发现的漏洞，排除已修复和误报，按导出时状态统计。资产统计仅覆盖这些漏洞涉及的资产；标题及操作系统为当前登记信息。漏洞类型按标签组合分类，总数包含信息和未知等级。图表从顶部顺时针对应统计表行顺序，空数据以灰色显示。",
	}
	if task.StartedAt != nil {
		seconds := calculateTaskDurationSeconds(task.StartedAt, task.FinishedAt, now)
		report.Duration = fmt.Sprintf("%02d:%02d:%02d", seconds/3600, seconds/60%60, seconds%60)
	}
	assets := make(map[string]*dto.ScanReportAsset)
	assetURLs := make(map[string]map[string]bool)
	products := make(map[string]map[string]bool)
	types, protocols := make(map[string]int), make(map[string]int)
	groups := make(map[string]*dto.ScanReportVulnerability)
	for i, finding := range findings {
		v := finding.Vulnerability
		severity := reportSeverity(v.Severity)
		addReportCount(&report.Totals, severity)
		tags := parseJSONStrings(v.Tags)
		sort.Strings(tags)
		kind := reportValue(strings.Join(tags, ", "))
		location := firstNonEmpty(derefString(v.AssetPath), derefString(v.AssetEndpoint), derefString(v.AssetHost))
		item := dto.ScanReportVulnerability{
			Index: i + 1, Count: 1, Name: reportValue(v.VulnerabilityName), Severity: reportSeverityLabel(severity), Type: kind,
			TemplateID: reportValue(v.TemplateID), Status: reportStatus(v.Status),
			Description: reportValue(derefString(v.Description)), Impact: reportValue(derefString(v.Impact)),
			Remediation: reportValue(derefString(v.Remediation)), CVSS: reportValue(exportOptionalFloat(v.CVSSScore)),
			FirstFound: reportTime(&v.FirstFoundAt), LastFound: reportTime(&v.LastFoundAt), Location: reportValue(location),
		}
		report.Vulnerabilities = append(report.Vulnerabilities, item)
		key := v.TemplateID + "\x00" + item.Name + "\x00" + severity
		if group := groups[key]; group != nil {
			group.Count++
		} else {
			copyItem := item
			groups[key] = &copyItem
		}
		types[kind]++
		assetName := firstNonEmpty(derefString(v.AssetEndpoint), derefString(v.AssetHost), derefString(v.AssetPath))
		if assetName == "" {
			assetName = fmt.Sprintf("未记录资产（漏洞 %d）", v.ID)
		}
		asset := assets[assetName]
		if asset == nil {
			asset = &dto.ScanReportAsset{Name: assetName, Title: reportValue(finding.AssetTitle), OS: reportValue(finding.AssetOS)}
			assets[assetName] = asset
			assetURLs[assetName] = make(map[string]bool)
			products[assetName] = make(map[string]bool)
		}
		addReportCount(&asset.Counts, severity)
		if path := derefString(v.AssetPath); strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
			assetURLs[assetName][path] = true
		}
		if product := strings.TrimSpace(derefString(v.Product)); product != "" {
			products[assetName][product] = true
		}
		protocol := reportValue(derefString(v.Protocol))
		// One endpoint/protocol pair is one service, regardless of finding count.
		protocols[assetName+"\x00"+protocol] = 1
	}
	operatingSystems, services, risks := make(map[string]int), make(map[string]int), make(map[string]int)
	for name, asset := range assets {
		asset.Risk = reportRisk(asset.Counts)
		asset.URLCount = len(assetURLs[name])
		var names []string
		for product := range products[name] {
			names = append(names, product)
		}
		sort.Strings(names)
		asset.Framework = reportValue(strings.Join(names, ", "))
		report.Assets = append(report.Assets, *asset)
		operatingSystems[asset.OS]++
		risks[asset.Risk]++
	}
	sort.Slice(report.Assets, func(i, j int) bool { return report.Assets[i].Name < report.Assets[j].Name })
	for i := range report.Assets {
		report.Assets[i].Index = i + 1
	}
	for key := range protocols {
		services[strings.SplitN(key, "\x00", 2)[1]]++
	}
	report.OperatingSystems = reportStatistics(operatingSystems, len(assets))
	report.Services = reportStatistics(services, len(protocols))
	report.Types = reportStatistics(types, len(findings))
	if len(report.Types) > 5 {
		other := 0
		for _, row := range report.Types[5:] {
			other += row.Count
		}
		report.Types = report.Types[:5]
		report.Types = append(report.Types, dto.ScanReportStatistic{Name: "其他", Count: other, Percentage: reportPercentage(other, len(findings))})
	}
	for _, label := range []string{"高风险", "中风险", "低风险", "无风险", "未知"} {
		report.AssetRisks = append(report.AssetRisks, dto.ScanReportStatistic{Name: label, Count: risks[label], Percentage: reportPercentage(risks[label], len(assets))})
	}
	counts := []int{report.Totals.Critical, report.Totals.High, report.Totals.Medium, report.Totals.Low, report.Totals.Info, report.Totals.Unknown}
	for i, severity := range []string{"critical", "high", "medium", "low", "info", "unknown"} {
		report.Severities = append(report.Severities, dto.ScanReportStatistic{Name: reportSeverityLabel(severity), Count: counts[i], Percentage: reportPercentage(counts[i], len(findings))})
	}
	for _, group := range groups {
		report.TopVulnerabilities = append(report.TopVulnerabilities, *group)
	}
	sort.Slice(report.TopVulnerabilities, func(i, j int) bool {
		a, b := report.TopVulnerabilities[i], report.TopVulnerabilities[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Index < b.Index
	})
	if len(report.TopVulnerabilities) > 5 {
		report.TopVulnerabilities = report.TopVulnerabilities[:5]
	}
	for i := range report.TopVulnerabilities {
		report.TopVulnerabilities[i].Index = i + 1
	}
	report.Risk = reportRisk(report.Totals)
	return report
}

func reportValue(s string) string {
	if strings.TrimSpace(s) == "" {
		return "未记录"
	}
	return s
}

func reportTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "未记录"
	}
	return t.In(time.FixedZone("CST", 8*60*60)).Format("2006-01-02 15:04:05")
}

func reportSeverity(s string) string {
	switch s = strings.ToLower(strings.TrimSpace(s)); s {
	case "critical", "high", "medium", "low", "info":
		return s
	default:
		return "unknown"
	}
}

func reportSeverityLabel(s string) string {
	return map[string]string{"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息", "unknown": "未知"}[s]
}

func reportStatus(s string) string {
	if label := (map[string]string{"unreviewed": "未审核", "confirmed": "已确认", "ticketed": "已提单", "recurred": "复发", "ignored": "已忽略"})[strings.ToLower(strings.TrimSpace(s))]; label != "" {
		return label
	}
	return reportValue(s)
}

func addReportCount(counts *dto.ScanReportCounts, severity string) {
	counts.Total++
	switch severity {
	case "critical":
		counts.Critical++
	case "high":
		counts.High++
	case "medium":
		counts.Medium++
	case "low":
		counts.Low++
	case "info":
		counts.Info++
	default:
		counts.Unknown++
	}
}

func reportRisk(counts dto.ScanReportCounts) string {
	switch {
	case counts.Critical+counts.High > 0:
		return "高风险"
	case counts.Medium > 0:
		return "中风险"
	case counts.Low > 0:
		return "低风险"
	case counts.Total > 0:
		return "未知"
	default:
		return "无风险"
	}
}

func reportPercentage(count, total int) string {
	if total == 0 {
		return "0.00%"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(count)/float64(total))
}

func reportStatistics(counts map[string]int, total int) []dto.ScanReportStatistic {
	rows := make([]dto.ScanReportStatistic, 0, len(counts))
	for name, count := range counts {
		rows = append(rows, dto.ScanReportStatistic{Name: name, Count: count, Percentage: reportPercentage(count, total)})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Name < rows[j].Name
	})
	for i := range rows {
		rows[i].Index = i + 1
	}
	return rows
}
