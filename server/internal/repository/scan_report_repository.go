package repository

import (
	"context"
	"strconv"

	"ManScan/server/internal/model/entity"
)

// ScanReportFinding joins a current finding to its registered asset metadata.
type ScanReportFinding struct {
	entity.Vulnerability `gorm:"embedded"`
	AssetTitle           string
	AssetOS              string
}

// ListReportFindings returns current findings belonging to the exact latest task ID.
// Aggregate asset metadata first so duplicate asset rows cannot multiply findings.
func (r *scanTaskRepository) ListReportFindings(ctx context.Context, taskID int64) ([]ScanReportFinding, error) {
	taskKey := strconv.FormatInt(taskID, 10)
	endpoints := r.db.WithContext(ctx).Table("manscan_vulnerabilities").Select("asset_endpoint").Where("latest_scan_task_id = ?", taskKey)
	hostIPs := r.db.WithContext(ctx).Table("manscan_vulnerabilities").Select("asset_host").Where("latest_scan_task_id = ?", taskKey)
	domains := r.db.WithContext(ctx).Table("manscan_asset_domain").
		Select("domain, MAX(title) AS title").Where("domain IN (?)", endpoints).Group("domain")
	hosts := r.db.WithContext(ctx).Table("manscan_asset_host").
		Select("ip_address, MAX(os_type) AS os_type").Where("ip_address IN (?)", hostIPs).Group("ip_address")
	items := make([]ScanReportFinding, 0)
	err := r.db.WithContext(ctx).Table("manscan_vulnerabilities AS v").
		Select(`v.id, v.template_id, v.vulnerability_name, v.latest_scan_task_id,
			v.first_found_at, v.last_found_at, v.status, v.asset_path, v.asset_endpoint,
			v.asset_host, v.tags, v.severity, v.description, v.impact, v.cvss_score,
			v.protocol, v.product, v.remediation,
			COALESCE(d.title, '') AS asset_title, COALESCE(h.os_type, '') AS asset_os`).
		Joins("LEFT JOIN (?) AS d ON d.domain = v.asset_endpoint", domains).
		Joins("LEFT JOIN (?) AS h ON h.ip_address = v.asset_host", hosts).
		Where("v.latest_scan_task_id = ?", taskKey).
		Where("LOWER(TRIM(COALESCE(v.status, ''))) NOT IN ?", []string{"fixed", "false_positive"}).
		Order(vulnerabilitySeverityOrder).Order("v.id ASC").Find(&items).Error
	return items, err
}
