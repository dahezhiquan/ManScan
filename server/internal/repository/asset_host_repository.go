package repository

import (
	"context"
	"database/sql"
	"math"
	"strings"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type AssetHostRepository interface {
	List(ctx context.Context, query dto.ListAssetHostsQuery) (*dto.PageResult[AssetHostListRecord], error)
	EachFiltered(ctx context.Context, query dto.ListAssetHostsQuery, visit func(AssetHostExportRecord) error) error
	Detail(ctx context.Context, ipAddress string) (*AssetHostDetailRecord, error)
	UpdateManualNote(ctx context.Context, ipAddress string, manualNote *string) error
	SyncObservations(ctx context.Context, observations []AssetHostObservation, observedAt time.Time) error
}

type assetHostRepository struct {
	db *gorm.DB
}

type AssetHostObservation struct {
	IPAddress string
	Region    string
	IsAlive   bool
}

type AssetHostListRecord struct {
	entity.AssetHost   `gorm:"embedded"`
	VulnerabilityCount int `gorm:"column:vulnerability_count"`
	CriticalCount      int `gorm:"column:critical_count"`
	HighCount          int `gorm:"column:high_count"`
	MediumCount        int `gorm:"column:medium_count"`
	LowCount           int `gorm:"column:low_count"`
	PortCount          int `gorm:"column:port_count"`
}

type AssetHostDetailRecord struct {
	entity.AssetHost   `gorm:"embedded"`
	VulnerabilityCount int `gorm:"column:vulnerability_count"`
	CriticalCount      int `gorm:"column:critical_count"`
	HighCount          int `gorm:"column:high_count"`
	MediumCount        int `gorm:"column:medium_count"`
	LowCount           int `gorm:"column:low_count"`
	Ports              []entity.AssetHostPort
}

type AssetHostExportRecord struct {
	List  AssetHostListRecord
	Ports []entity.AssetHostPort
}

type assetHostVulnerabilityStats struct {
	VulnerabilityCount int
	CriticalCount      int
	HighCount          int
	MediumCount        int
	LowCount           int
}

func NewAssetHostRepository(db *gorm.DB) AssetHostRepository {
	return &assetHostRepository{db: db}
}

const assetHostListOrder = "h.last_alive_at DESC, h.id DESC"

// List 在同一只读快照中查询分页、总数和明细，避免并发更新导致筛选结果与统计不符。
func (r *assetHostRepository) List(ctx context.Context, query dto.ListAssetHostsQuery) (*dto.PageResult[AssetHostListRecord], error) {
	var result *dto.PageResult[AssetHostListRecord]
	err := r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		reader := assetHostRepository{db: tx}
		var err error
		result, err = reader.listHostPage(ctx, query)
		return err
	}, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (r *assetHostRepository) listHostPage(ctx context.Context, query dto.ListAssetHostsQuery) (*dto.PageResult[AssetHostListRecord], error) {
	if query.Page <= 0 {
		query.Page = 1
	}
	if query.PageSize <= 0 {
		query.PageSize = 10
	}
	result := &dto.PageResult[AssetHostListRecord]{
		Page: query.Page, PageSize: query.PageSize, Items: make([]AssetHostListRecord, 0),
	}

	// 关联筛选需要遍历匹配记录，支持窗口函数时同时计算总数，避免重复分组。
	filterByStats := len(query.RiskLevels) > 0 || query.HasVulnerability != nil || query.HasPort != nil
	offsetValid := query.Page-1 <= math.MaxInt/query.PageSize
	window := filterByStats && supportsAssetWindowCount(r.db.Dialector)
	columns := "h.id, h.ip_address"
	if window {
		columns += ", COUNT(*) OVER () AS matched_total"
	}
	var keys []struct {
		ID           int64
		IPAddress    string
		MatchedTotal int
	}
	if offsetValid {
		if err := r.hostPageCandidates(ctx, query).Select(columns).Order(assetHostListOrder).
			Offset((query.Page - 1) * query.PageSize).Limit(query.PageSize).Find(&keys).Error; err != nil {
			return nil, err
		}
	}

	// 越界时窗口无法携带总数，仍须返回准确的页数和空数组。
	switch {
	case window && len(keys) > 0:
		result.Total = keys[0].MatchedTotal
	case len(keys) < query.PageSize && (query.Page == 1 || len(keys) > 0):
		result.Total = (query.Page-1)*query.PageSize + len(keys)
	default:
		var total int64
		if err := r.hostPageCandidates(ctx, query).Count(&total).Error; err != nil {
			return nil, err
		}
		result.Total = int(total)
	}
	if result.Total > 0 {
		result.TotalPages = 1 + (result.Total-1)/query.PageSize
	}
	if len(keys) == 0 {
		return result, nil
	}

	ids := make([]int64, len(keys))
	addresses := make([]string, len(keys))
	for i, key := range keys {
		ids[i], addresses[i] = key.ID, key.IPAddress
	}
	if err := r.hostListRows(ctx, addresses).Where("h.id IN ?", ids).Find(&result.Items).Error; err != nil {
		return nil, err
	}
	return result, nil
}

// hostPageCandidates 只有最高风险筛选需要先按等级汇总。存在性筛选命中首条即可。
func (r *assetHostRepository) hostPageCandidates(ctx context.Context, query dto.ListAssetHostsQuery) *gorm.DB {
	db := r.db.WithContext(ctx).Table("manscan_asset_host AS h")
	if len(query.RiskLevels) > 0 {
		db = r.joinHostVulnerabilities(ctx, db, nil)
	} else if query.HasVulnerability != nil {
		db = db.Where(`EXISTS (SELECT 1 FROM manscan_vulnerabilities
			WHERE asset_host = h.ip_address AND asset_host <> ''
			AND LOWER(COALESCE(status, '')) NOT IN ?) = ?`, excludedAssetVulnerabilityStatuses, *query.HasVulnerability)
		query.HasVulnerability = nil
	}
	if query.HasPort != nil {
		db = db.Where(`EXISTS (SELECT 1 FROM manscan_asset_host_port
			WHERE ip_address = h.ip_address AND ip_address <> '' AND is_alive = ? AND port_number IS NOT NULL) = ?`, true, *query.HasPort)
		query.HasPort = nil
	}
	return r.applyListFilters(db, query)
}

func (r *assetHostRepository) assetHostListItemsQuery(ctx context.Context, query dto.ListAssetHostsQuery) *gorm.DB {
	return r.applyListFilters(r.hostListRows(ctx, nil), query)
}

// hostListRows 保留数据库的 IP 比较规则。导出传 nil 时统计全部匹配主机。
func (r *assetHostRepository) hostListRows(ctx context.Context, addresses []string) *gorm.DB {
	ports := r.db.WithContext(ctx).Table("manscan_asset_host_port").
		Select("ip_address, COUNT(DISTINCT port_number) AS port_count").
		Where("ip_address <> '' AND is_alive = ?", true).Group("ip_address")
	if addresses != nil {
		ports = ports.Where("ip_address IN ?", addresses)
	}
	db := r.db.WithContext(ctx).Table("manscan_asset_host AS h")
	return r.joinHostVulnerabilities(ctx, db, addresses).
		Joins("LEFT JOIN (?) AS p ON p.ip_address = h.ip_address", ports).
		Select(`h.*,
			COALESCE(v.vulnerability_count, 0) AS vulnerability_count,
			COALESCE(v.critical_count, 0) AS critical_count,
			COALESCE(v.high_count, 0) AS high_count,
			COALESCE(v.medium_count, 0) AS medium_count,
			COALESCE(v.low_count, 0) AS low_count,
			COALESCE(p.port_count, 0) AS port_count`).
		Order(assetHostListOrder)
}

func (r *assetHostRepository) Detail(ctx context.Context, ipAddress string) (*AssetHostDetailRecord, error) {
	ipAddress = strings.TrimSpace(ipAddress)
	if ipAddress == "" {
		return nil, gorm.ErrRecordNotFound
	}

	var asset entity.AssetHost
	if err := r.db.WithContext(ctx).
		Where("ip_address = ?", ipAddress).
		First(&asset).Error; err != nil {
		return nil, err
	}

	stats, err := r.assetHostVulnerabilityStats(ctx, ipAddress)
	if err != nil {
		return nil, err
	}

	ports := make([]entity.AssetHostPort, 0)
	if err := r.db.WithContext(ctx).
		Where("ip_address = ?", ipAddress).
		Order("is_alive DESC").
		Order("port_number ASC").
		Order("id ASC").
		Find(&ports).Error; err != nil {
		return nil, err
	}

	return &AssetHostDetailRecord{
		AssetHost:          asset,
		VulnerabilityCount: stats.VulnerabilityCount,
		CriticalCount:      stats.CriticalCount,
		HighCount:          stats.HighCount,
		MediumCount:        stats.MediumCount,
		LowCount:           stats.LowCount,
		Ports:              ports,
	}, nil
}

func (r *assetHostRepository) UpdateManualNote(ctx context.Context, ipAddress string, manualNote *string) error {
	ipAddress = strings.TrimSpace(ipAddress)
	if ipAddress == "" {
		return gorm.ErrRecordNotFound
	}

	var asset entity.AssetHost
	if err := r.db.WithContext(ctx).
		Select("id").
		Where("ip_address = ?", ipAddress).
		First(&asset).Error; err != nil {
		return err
	}

	return r.db.WithContext(ctx).
		Model(&entity.AssetHost{}).
		Where("id = ?", asset.ID).
		Update("manual_note", manualNote).Error
}

func (r *assetHostRepository) assetHostVulnerabilityStats(ctx context.Context, ipAddress string) (assetHostVulnerabilityStats, error) {
	var stats assetHostVulnerabilityStats
	err := r.db.WithContext(ctx).
		Model(&entity.Vulnerability{}).
		Select(`COUNT(*) AS vulnerability_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'critical' THEN 1 ELSE 0 END), 0) AS critical_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'high' THEN 1 ELSE 0 END), 0) AS high_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'medium' THEN 1 ELSE 0 END), 0) AS medium_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'low' THEN 1 ELSE 0 END), 0) AS low_count`).
		Where("asset_host = ?", ipAddress).
		Where("LOWER(COALESCE(status, '')) NOT IN ?", excludedAssetVulnerabilityStatuses).
		Scan(&stats).Error
	return stats, err
}

func (r *assetHostRepository) joinHostVulnerabilities(ctx context.Context, db *gorm.DB, addresses []string) *gorm.DB {
	stats := r.db.WithContext(ctx).Table("manscan_vulnerabilities").
		Select(`asset_host, COUNT(*) AS vulnerability_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'critical' THEN 1 ELSE 0 END) AS critical_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'high' THEN 1 ELSE 0 END) AS high_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'medium' THEN 1 ELSE 0 END) AS medium_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'low' THEN 1 ELSE 0 END) AS low_count`)
	if addresses != nil {
		stats = stats.Where("asset_host IN ?", addresses)
	}
	stats = stats.Where("asset_host IS NOT NULL AND asset_host <> ''").
		Where("LOWER(COALESCE(status, '')) NOT IN ?", excludedAssetVulnerabilityStatuses).
		Group("asset_host")
	return db.Joins("LEFT JOIN (?) AS v ON v.asset_host = h.ip_address", stats)
}

func (r *assetHostRepository) applyListFilters(db *gorm.DB, query dto.ListAssetHostsQuery) *gorm.DB {
	if keyword := strings.TrimSpace(query.Keyword); keyword != "" {
		like := "%" + escapeLikeValue(strings.ToLower(keyword)) + "%"
		db = db.Where("LOWER(COALESCE(h.ip_address, '')) LIKE ?", like)
	}
	if strings.TrimSpace(query.Owner) != "" {
		db = applyLikeAnyFilter(db, "h.owner", []string{query.Owner})
	}
	if strings.TrimSpace(query.OSType) != "" {
		db = applyLikeAnyFilter(db, "h.os_type", []string{query.OSType})
	}
	if strings.TrimSpace(query.Region) != "" {
		db = applyLikeAnyFilter(db, "h.region", []string{query.Region})
	}
	if strings.TrimSpace(query.AssetAddress) != "" {
		db = applyLikeAnyFilter(db, "h.ip_address", []string{query.AssetAddress})
	}
	if len(query.RiskLevels) > 0 {
		db = applyAssetRiskLevelFilter(db, query.RiskLevels)
	}
	if query.HasVulnerability != nil {
		if *query.HasVulnerability {
			db = db.Where("COALESCE(v.vulnerability_count, 0) > 0")
		} else {
			db = db.Where("COALESCE(v.vulnerability_count, 0) = 0")
		}
	}
	if query.HasPort != nil {
		if *query.HasPort {
			db = db.Where("COALESCE(p.port_count, 0) > 0")
		} else {
			db = db.Where("COALESCE(p.port_count, 0) = 0")
		}
	}
	if query.IsAlive != nil {
		db = db.Where("h.is_alive = ?", *query.IsAlive)
	}
	return db
}

func (r *assetHostRepository) SyncObservations(ctx context.Context, observations []AssetHostObservation, observedAt time.Time) error {
	observations = uniqueAssetHostObservations(observations)
	if len(observations) == 0 {
		return nil
	}
	if observedAt.IsZero() {
		observedAt = time.Now()
	}

	const batchSize = 500
	for start := 0; start < len(observations); start += batchSize {
		end := start + batchSize
		if end > len(observations) {
			end = len(observations)
		}
		batch := observations[start:end]
		items := make([]map[string]interface{}, 0, end-start)
		for _, observation := range batch {
			item := map[string]interface{}{
				"ip_address":      observation.IPAddress,
				"scan_created_at": observedAt,
				"last_alive_at":   observedAt,
				"is_alive":        observation.IsAlive,
				"region":          nil,
			}
			if observation.Region != "" {
				item["region"] = observation.Region
			}
			items = append(items, item)
		}
		if err := r.db.WithContext(ctx).
			Table("manscan_asset_host").
			Clauses(clause.OnConflict{
				Columns:   []clause.Column{{Name: "ip_address"}},
				DoUpdates: clause.AssignmentColumns([]string{"last_alive_at", "is_alive", "region"}),
			}).
			Create(&items).Error; err != nil {
			return err
		}
	}
	return nil
}

func uniqueAssetHostObservations(values []AssetHostObservation) []AssetHostObservation {
	result := make([]AssetHostObservation, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value.IPAddress = strings.TrimSpace(value.IPAddress)
		value.Region = strings.TrimSpace(value.Region)
		if value.IPAddress == "" {
			continue
		}
		if _, ok := seen[value.IPAddress]; ok {
			continue
		}
		seen[value.IPAddress] = struct{}{}
		result = append(result, value)
	}
	return result
}
