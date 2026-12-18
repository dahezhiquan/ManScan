package service

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sync/singleflight"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/pkg/logx"
	"ManScan/server/internal/repository"
)

// DashboardService 定义主页各区块的数据获取服务。
type DashboardService interface {
	GetBadges(ctx context.Context) (*dto.DashboardBadgesResponse, error)
	GetOverview(ctx context.Context) (*dto.DashboardOverviewResponse, error)
	GetAssetRisks(ctx context.Context) (*dto.DashboardAssetRisksResponse, error)
	GetHostRankings(ctx context.Context) (*dto.DashboardHostRankingsResponse, error)
	GetServiceFingerprints(ctx context.Context) (*dto.DashboardServiceFingerprintsResponse, error)
}

type dashboardService struct {
	repository  repository.DashboardRepository
	logger      *logx.Logger
	riskQueries singleflight.Group
}

// ErrDashboardUnavailable 表示主页数据暂时无法获取。
var ErrDashboardUnavailable = errors.New("仪表盘数据暂不可用")

const dashboardQueryTimeout = 5 * time.Second

// NewDashboardService 创建带查询时限的主页统计服务。
func NewDashboardService(repo repository.DashboardRepository, logger *logx.Logger) DashboardService {
	return &dashboardService{repository: repo, logger: logger}
}

// GetBadges 获取导航栏计数。
func (dashboard *dashboardService) GetBadges(ctx context.Context) (*dto.DashboardBadgesResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, dashboardQueryTimeout)
	defer cancel()
	counts, err := dashboard.repository.FindBadges(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "badges", err)
	}
	return &dto.DashboardBadgesResponse{RunningScans: counts.RunningScans, UnreviewedVulnerabilities: counts.UnreviewedVulnerabilities}, nil
}

func addDashboardSeverity(counts *dto.DashboardPendingVulnerabilityCounts, count entity.DashboardVulnerabilityCount) {
	counts.Total += count.Count
	switch count.Severity {
	case "critical":
		counts.Critical += count.Count
	case "high":
		counts.High += count.Count
	case "medium":
		counts.Medium += count.Count
	case "low":
		counts.Low += count.Count
	}
}

// GetOverview 从同一份分组数据生成状态和三个等级分布。
func (dashboard *dashboardService) GetOverview(ctx context.Context) (*dto.DashboardOverviewResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, dashboardQueryTimeout)
	defer cancel()
	counts, err := dashboard.repository.ListVulnerabilityCounts(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "vulnerability_counts", err)
	}
	ports, err := dashboard.repository.CountHighRiskOpenPorts(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "high_risk_ports", err)
	}
	result := &dto.DashboardOverviewResponse{HighRiskOpenPorts: ports}
	for _, count := range counts {
		result.VulnerabilityStatus.Total += count.Count
		switch count.Status {
		case vulnerabilityStatusUnreviewed:
			result.VulnerabilityStatus.Unreviewed += count.Count
			addDashboardSeverity(&result.PendingVulnerabilities, count)
		case vulnerabilityStatusConfirmed:
			result.VulnerabilityStatus.Confirmed += count.Count
		case vulnerabilityStatusTicketed:
			result.VulnerabilityStatus.Ticketed += count.Count
		case vulnerabilityStatusFixed:
			result.VulnerabilityStatus.Fixed += count.Count
			addDashboardSeverity(&result.FixedVulnerabilities, count)
		case vulnerabilityStatusRecurred:
			result.VulnerabilityStatus.Recurred += count.Count
		case vulnerabilityStatusFalsePositive:
			result.VulnerabilityStatus.FalsePositive += count.Count
		case vulnerabilityStatusIgnored:
			result.VulnerabilityStatus.Ignored += count.Count
		case vulnerabilityStatusRiskIgnored:
			result.VulnerabilityStatus.RiskIgnored += count.Count
		}
		switch count.Status {
		case vulnerabilityStatusConfirmed, vulnerabilityStatusTicketed, vulnerabilityStatusRecurred, vulnerabilityStatusIgnored, vulnerabilityStatusRiskIgnored:
			addDashboardSeverity(&result.ProcessedVulnerabilities, count)
		}
	}
	return result, nil
}

// GetAssetRisks 获取主机与域名资产的最高风险等级分布。
func (dashboard *dashboardService) GetAssetRisks(ctx context.Context) (*dto.DashboardAssetRisksResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, dashboardQueryTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return nil, ErrDashboardUnavailable
	}
	// 只合并同时进行的全局统计，不缓存已完成的结果。单个客户端退出不影响其他等待者。
	result := dashboard.riskQueries.DoChan("asset-risks", func() (any, error) {
		shared, stop := context.WithTimeout(context.WithoutCancel(ctx), dashboardQueryTimeout)
		defer stop()
		return dashboard.loadAssetRisks(shared)
	})
	select {
	case <-ctx.Done():
		return nil, ErrDashboardUnavailable
	case r := <-result:
		if r.Err != nil {
			return nil, r.Err
		}
		data := *r.Val.(*dto.DashboardAssetRisksResponse)
		return &data, nil
	}
}

func (dashboard *dashboardService) loadAssetRisks(ctx context.Context) (*dto.DashboardAssetRisksResponse, error) {
	hosts, err := dashboard.repository.FindHostRiskCounts(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "host_risks", err)
	}
	domains, err := dashboard.repository.FindDomainRiskCounts(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "domain_risks", err)
	}
	return &dto.DashboardAssetRisksResponse{Hosts: toDashboardAssetRiskCounts(hosts), Domains: toDashboardAssetRiskCounts(domains)}, nil
}

// GetHostRankings 获取主机漏洞数量与开放端口数量 Top10。
func (dashboard *dashboardService) GetHostRankings(ctx context.Context) (*dto.DashboardHostRankingsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, dashboardQueryTimeout)
	defer cancel()
	vulnerabilities, err := dashboard.repository.ListTopHostVulnerabilities(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "host_vulnerability_rankings", err)
	}
	ports, err := dashboard.repository.ListTopHostPorts(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "host_port_rankings", err)
	}
	result := &dto.DashboardHostRankingsResponse{
		TopVulnerabilities: make([]dto.DashboardHostVulnerabilityRank, 0, len(vulnerabilities)),
		TopPorts:           make([]dto.DashboardHostPortRank, 0, len(ports)),
	}
	for _, host := range vulnerabilities {
		result.TopVulnerabilities = append(result.TopVulnerabilities, dto.DashboardHostVulnerabilityRank{IPAddress: host.IPAddress, VulnerabilityCount: host.Count})
	}
	for _, host := range ports {
		result.TopPorts = append(result.TopPorts, dto.DashboardHostPortRank{IPAddress: host.IPAddress, PortCount: host.Count})
	}
	return result, nil
}

// GetServiceFingerprints 获取域名应用与主机端口服务指纹数量 Top10。
func (dashboard *dashboardService) GetServiceFingerprints(ctx context.Context) (*dto.DashboardServiceFingerprintsResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, dashboardQueryTimeout)
	defer cancel()
	domains, err := dashboard.repository.ListTopDomainFingerprints(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "domain_fingerprints", err)
	}
	hosts, err := dashboard.repository.ListTopHostFingerprints(ctx)
	if err != nil {
		return nil, dashboard.queryError(ctx, "host_fingerprints", err)
	}
	result := &dto.DashboardServiceFingerprintsResponse{
		Domains: make([]dto.DashboardDomainFingerprintRank, 0, len(domains)),
		Hosts:   make([]dto.DashboardHostFingerprintRank, 0, len(hosts)),
	}
	for _, fingerprint := range domains {
		result.Domains = append(result.Domains, dto.DashboardDomainFingerprintRank{AppName: fingerprint.Fingerprint, Count: fingerprint.Count})
	}
	for _, fingerprint := range hosts {
		result.Hosts = append(result.Hosts, dto.DashboardHostFingerprintRank{ServiceName: fingerprint.Fingerprint, Count: fingerprint.Count})
	}
	return result, nil
}

func (dashboard *dashboardService) queryError(ctx context.Context, operation string, err error) error {
	if dashboard.logger != nil {
		dashboard.logger.Error("dashboard query failed", "operation", operation, "error", err, "context_error", ctx.Err())
	}
	return ErrDashboardUnavailable
}

func toDashboardAssetRiskCounts(counts entity.DashboardAssetRiskCount) dto.DashboardAssetRiskCounts {
	return dto.DashboardAssetRiskCounts{
		Critical: counts.Critical, High: counts.High, Medium: counts.Medium,
		Low: counts.Low, NoRisk: counts.NoRisk, Unknown: counts.Unknown,
	}
}
