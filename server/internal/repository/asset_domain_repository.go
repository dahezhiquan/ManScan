package repository

import (
	"context"
	"math"
	"strconv"
	"strings"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"

	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type AssetDomainRepository interface {
	List(ctx context.Context, query dto.ListAssetDomainsQuery) (*dto.PageResult[AssetDomainListRecord], error)
	EachFiltered(ctx context.Context, query dto.ListAssetDomainsQuery, visit func(AssetDomainExportRecord) error) error
	Detail(ctx context.Context, domain string) (*AssetDomainDetailRecord, error)
	UpdateManualNote(ctx context.Context, domain string, manualNote *string) error
	ListNetworkItems(ctx context.Context) ([]AssetDomainNetworkItem, error)
	SyncObservations(ctx context.Context, observations []AssetDomainObservation, checkedDomains []string, observedAt time.Time) error
	SyncServiceAssets(ctx context.Context, observations []AssetDomainServiceAssetObservation, checkedDomains []string, missingDomains []AssetDomainObservation, observedAt time.Time) error
	MarkServiceAssetsInactive(ctx context.Context, observations []AssetDomainServiceAssetObservation, checkedDomains []string, observedAt time.Time) error
}

type assetDomainRepository struct {
	db *gorm.DB
}

type AssetDomainObservation struct {
	Domain         string
	Region         string
	HTTPStatusCode uint
	Title          string
	Request        string
	Response       string
}

type AssetDomainNetworkItem struct {
	ItemName      string
	SmallCategory string
}

type AssetDomainServiceAssetObservation struct {
	Domain         string
	AppName        string
	AppVersion     string
	PortProtocol   string
	NonHTTPService bool
}

type AssetDomainListRecord struct {
	entity.AssetDomain `gorm:"embedded"`
	VulnerabilityCount int `gorm:"column:vulnerability_count"`
	CriticalCount      int `gorm:"column:critical_count"`
	HighCount          int `gorm:"column:high_count"`
	MediumCount        int `gorm:"column:medium_count"`
	LowCount           int `gorm:"column:low_count"`
	ComponentCount     int `gorm:"column:component_count"`
}

type AssetDomainDetailRecord struct {
	entity.AssetDomain `gorm:"embedded"`
	VulnerabilityCount int `gorm:"column:vulnerability_count"`
	CriticalCount      int `gorm:"column:critical_count"`
	HighCount          int `gorm:"column:high_count"`
	MediumCount        int `gorm:"column:medium_count"`
	LowCount           int `gorm:"column:low_count"`
	ServiceAssets      []entity.AssetDomainServiceAsset
	TitleHistories     []entity.AssetDomainTitleHistory
}

type AssetDomainExportRecord struct {
	List           AssetDomainListRecord
	ServiceAssets  []entity.AssetDomainServiceAsset
	TitleHistories []entity.AssetDomainTitleHistory
}

type assetDomainVulnerabilityStats struct {
	VulnerabilityCount int
	CriticalCount      int
	HighCount          int
	MediumCount        int
	LowCount           int
}

var excludedAssetVulnerabilityStatuses = []string{"fixed", "false_positive"}

func NewAssetDomainRepository(db *gorm.DB) AssetDomainRepository {
	return &assetDomainRepository{db: db}
}

func (r *assetDomainRepository) ListNetworkItems(ctx context.Context) ([]AssetDomainNetworkItem, error) {
	items := make([]AssetDomainNetworkItem, 0)
	if err := r.db.WithContext(ctx).
		Model(&entity.AssetConfigCenter{}).
		Select("item_name, small_category").
		Where("big_category = ?", "network").
		Order("id ASC").
		Find(&items).Error; err != nil {
		return nil, err
	}
	return uniqueNonEmptyAssetDomainNetworkItems(items), nil
}

func (r *assetDomainRepository) SyncObservations(ctx context.Context, observations []AssetDomainObservation, checkedDomains []string, observedAt time.Time) error {
	observations = normalizeAssetDomainObservationText(observations)
	observations = uniqueAssetDomainObservations(observations)
	checkedDomains = uniqueNonEmptyAssetDomains(checkedDomains)
	if len(observations) == 0 && len(checkedDomains) == 0 {
		return nil
	}
	if observedAt.IsZero() {
		observedAt = time.Now()
	}

	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := upsertAliveAssetDomainObservations(ctx, tx, observations, observedAt); err != nil {
			return err
		}
		if err := syncAssetDomainTitleHistory(ctx, tx, observations, observedAt, len(checkedDomains) > 0); err != nil {
			return err
		}
		aliveDomains := assetDomainObservationDomains(observations)
		notAliveDomains := assetDomainDifference(checkedDomains, aliveDomains)
		if len(notAliveDomains) == 0 {
			return nil
		}
		if err := tx.WithContext(ctx).
			Model(&entity.AssetDomain{}).
			Where("domain IN ?", notAliveDomains).
			Update("is_alive", false).Error; err != nil {
			return err
		}
		return markStaleAssetDomainTitleHistories(ctx, tx, notAliveDomains)
	})
}

// normalizeAssetDomainObservationText makes HTTP-derived text safe for utf8mb4 columns.
// Probe responses can contain bytes from legacy or incorrectly declared encodings.
func normalizeAssetDomainObservationText(values []AssetDomainObservation) []AssetDomainObservation {
	if len(values) == 0 {
		return values
	}
	result := make([]AssetDomainObservation, len(values))
	copy(result, values)
	for i := range result {
		result[i].Title = strings.ToValidUTF8(result[i].Title, "�")
		result[i].Response = strings.ToValidUTF8(result[i].Response, "�")
	}
	return result
}

func (r *assetDomainRepository) SyncServiceAssets(ctx context.Context, observations []AssetDomainServiceAssetObservation, checkedDomains []string, missingDomains []AssetDomainObservation, observedAt time.Time) error {
	observations = uniqueAssetDomainServiceAssetObservations(observations)
	checkedDomains = uniqueNonEmptyAssetDomains(checkedDomains)
	if len(observations) == 0 && len(checkedDomains) == 0 {
		return nil
	}
	if observedAt.IsZero() {
		observedAt = time.Now()
	}

	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := createMissingAssetDomains(ctx, tx, missingDomains, observedAt); err != nil {
			return err
		}
		if err := upsertAssetDomainServiceAssets(ctx, tx, observations, observedAt); err != nil {
			return err
		}
		return markStaleAssetDomainServiceAssets(ctx, tx, observations, checkedDomains, observedAt)
	})
}

// createMissingAssetDomains inserts parent records without changing existing assets.
func createMissingAssetDomains(ctx context.Context, db *gorm.DB, observations []AssetDomainObservation, observedAt time.Time) error {
	observations = uniqueAssetDomainObservations(normalizeAssetDomainObservationText(observations))
	items := make([]map[string]interface{}, 0, len(observations))
	for _, observation := range observations {
		var region interface{}
		if observation.Region != "" {
			region = observation.Region
		}
		items = append(items, map[string]interface{}{
			"domain":         observation.Domain,
			"title":          observation.Title,
			"region":         region,
			"is_alive":       true,
			"first_alive_at": observedAt,
			"last_alive_at":  observedAt,
		})
	}
	if len(items) == 0 {
		return nil
	}
	return db.WithContext(ctx).Table("manscan_asset_domain").
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "domain"}},
			DoUpdates: clause.Assignments(map[string]interface{}{"domain": gorm.Expr("domain")}),
		}).
		CreateInBatches(&items, 500).Error
}

func (r *assetDomainRepository) MarkServiceAssetsInactive(ctx context.Context, observations []AssetDomainServiceAssetObservation, checkedDomains []string, observedAt time.Time) error {
	checkedDomains = uniqueNonEmptyAssetDomains(checkedDomains)
	if len(checkedDomains) == 0 {
		return nil
	}
	if observedAt.IsZero() {
		observedAt = time.Now()
	}
	return markStaleAssetDomainServiceAssets(ctx, r.db, uniqueAssetDomainServiceAssetObservations(observations), checkedDomains, observedAt)
}

// List 只在筛选依赖关联统计时才在分页前计算相应统计。
func (r *assetDomainRepository) List(ctx context.Context, query dto.ListAssetDomainsQuery) (*dto.PageResult[AssetDomainListRecord], error) {
	if query.Page <= 0 {
		query.Page = 1
	}
	if query.PageSize <= 0 {
		query.PageSize = 10
	}

	result := &dto.PageResult[AssetDomainListRecord]{
		Page: query.Page, PageSize: query.PageSize,
		Items: make([]AssetDomainListRecord, 0),
	}
	filterByVulnerabilities := len(query.RiskLevels) > 0 || query.HasVulnerability != nil
	filterByStats := filterByVulnerabilities || query.HasComponent != nil
	if filterByStats && query.Page-1 <= math.MaxInt/query.PageSize && supportsDomainWindowCount(r.db.Dialector) {
		if err := r.listDomainStatsPage(ctx, query, result); err != nil {
			return nil, err
		}
		// 越界页没有记录可携带总数，仍需单独查询，供前端回退到最后一页。
		if len(result.Items) != 0 || query.Page == 1 {
			return result, nil
		}
	}

	base := r.db.WithContext(ctx).Table("manscan_asset_domain AS a")
	if filterByVulnerabilities {
		base = r.joinDomainVulnerabilities(ctx, base, nil)
	}
	if query.HasComponent != nil {
		base = r.joinDomainComponents(ctx, base, nil)
	}
	var total int64
	if err := r.applyListFilters(base, query).Count(&total).Error; err != nil {
		return nil, err
	}
	result.Total = int(total)
	if total > 0 {
		result.TotalPages = 1 + (result.Total-1)/query.PageSize
	}
	if query.Page > result.TotalPages {
		return result, nil
	}

	offset := (query.Page - 1) * query.PageSize
	if filterByStats {
		if err := r.assetDomainListItemsQuery(ctx, query).Offset(offset).Limit(query.PageSize).Find(&result.Items).Error; err != nil {
			return nil, err
		}
	} else if err := r.listDomainPage(ctx, query, offset, result); err != nil {
		return nil, err
	}
	return result, nil
}

// 只在已知支持窗口函数的数据库上使用，未识别版本沿用独立计数。
func supportsDomainWindowCount(dialect gorm.Dialector) bool {
	if dialect.Name() == "sqlite" {
		return true
	}
	driver, ok := dialect.(*mysql.Dialector)
	if !ok || strings.Contains(driver.ServerVersion, "MariaDB") {
		return false
	}
	major, _, _ := strings.Cut(driver.ServerVersion, ".")
	version, err := strconv.Atoi(major)
	return err == nil && version >= 8
}

// listDomainStatsPage 在筛选后、分页前获取总数，窗口排序时只携带主键与统计列。
func (r *assetDomainRepository) listDomainStatsPage(ctx context.Context, query dto.ListAssetDomainsQuery, result *dto.PageResult[AssetDomainListRecord]) error {
	matches := r.assetDomainListItemsQuery(ctx, query).
		Select("a.id AS asset_id, COUNT(*) OVER () AS matched_total, " + assetDomainStatsColumns).
		Offset((query.Page - 1) * query.PageSize).Limit(query.PageSize)
	var rows []struct {
		AssetDomainListRecord `gorm:"embedded"`
		MatchedTotal          int
	}
	if err := r.db.WithContext(ctx).Table("manscan_asset_domain AS a").
		Select("a.*, p.*").Joins("JOIN (?) AS p ON p.asset_id = a.id", matches).
		Order(assetDomainListOrder).Find(&rows).Error; err != nil {
		return err
	}
	if len(rows) > 0 {
		result.Total = rows[0].MatchedTotal
		result.TotalPages = 1 + (result.Total-1)/query.PageSize
		result.Items = make([]AssetDomainListRecord, len(rows))
		for i := range rows {
			result.Items[i] = rows[i].AssetDomainListRecord
		}
	}
	return nil
}

func (r *assetDomainRepository) listDomainPage(ctx context.Context, query dto.ListAssetDomainsQuery, offset int, result *dto.PageResult[AssetDomainListRecord]) error {
	// 先用窄列定位页面，避免排序和跳过前面各页时读取请求、响应等大字段。
	var keys []struct {
		ID     int64
		Domain string
	}
	page := r.applyListFilters(r.db.WithContext(ctx).Table("manscan_asset_domain AS a"), query)
	if err := page.Select("a.id, a.domain").Order(assetDomainListOrder).
		Offset(offset).Limit(query.PageSize).Find(&keys).Error; err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	ids := make([]int64, len(keys))
	domains := make([]string, len(keys))
	for i, key := range keys {
		ids[i], domains[i] = key.ID, key.Domain
	}
	return r.domainListRows(ctx, domains).Where("a.id IN ?", ids).Find(&result.Items).Error
}

const assetDomainListOrder = "a.last_alive_at DESC, a.id DESC"

const assetDomainStatsColumns = `COALESCE(v.vulnerability_count, 0) AS vulnerability_count,
	COALESCE(v.critical_count, 0) AS critical_count,
	COALESCE(v.high_count, 0) AS high_count,
	COALESCE(v.medium_count, 0) AS medium_count,
	COALESCE(v.low_count, 0) AS low_count,
	COALESCE(c.component_count, 0) AS component_count`

func (r *assetDomainRepository) assetDomainListItemsQuery(ctx context.Context, query dto.ListAssetDomainsQuery) *gorm.DB {
	return r.applyListFilters(r.domainListRows(ctx, nil), query)
}

// domainListRows 在数据库内按原有排序规则关联端点，保留完整资产字段和零值统计。
func (r *assetDomainRepository) domainListRows(ctx context.Context, domains []string) *gorm.DB {
	rows := r.db.WithContext(ctx).Table("manscan_asset_domain AS a")
	rows = r.joinDomainVulnerabilities(ctx, rows, domains)
	rows = r.joinDomainComponents(ctx, rows, domains)
	return rows.Select("a.*, " + assetDomainStatsColumns).Order(assetDomainListOrder)
}

func (r *assetDomainRepository) Detail(ctx context.Context, domain string) (*AssetDomainDetailRecord, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil, gorm.ErrRecordNotFound
	}

	var asset entity.AssetDomain
	if err := r.db.WithContext(ctx).
		Where("domain = ?", domain).
		First(&asset).Error; err != nil {
		return nil, err
	}

	stats, err := r.assetDomainVulnerabilityStats(ctx, domain)
	if err != nil {
		return nil, err
	}

	serviceAssets := make([]entity.AssetDomainServiceAsset, 0)
	if err := r.db.WithContext(ctx).
		Where("domain = ?", domain).
		Order("is_alive DESC").
		Order("last_found_at DESC").
		Order("id DESC").
		Find(&serviceAssets).Error; err != nil {
		return nil, err
	}

	titleHistories := make([]entity.AssetDomainTitleHistory, 0)
	if err := r.db.WithContext(ctx).
		Where("domain = ?", domain).
		Order("is_alive DESC").
		Order("latest_title_alive_at DESC").
		Order("id DESC").
		Find(&titleHistories).Error; err != nil {
		return nil, err
	}

	return &AssetDomainDetailRecord{
		AssetDomain:        asset,
		VulnerabilityCount: stats.VulnerabilityCount,
		CriticalCount:      stats.CriticalCount,
		HighCount:          stats.HighCount,
		MediumCount:        stats.MediumCount,
		LowCount:           stats.LowCount,
		ServiceAssets:      serviceAssets,
		TitleHistories:     titleHistories,
	}, nil
}

func (r *assetDomainRepository) UpdateManualNote(ctx context.Context, domain string, manualNote *string) error {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return gorm.ErrRecordNotFound
	}

	var asset entity.AssetDomain
	if err := r.db.WithContext(ctx).
		Select("id").
		Where("domain = ?", domain).
		First(&asset).Error; err != nil {
		return err
	}

	return r.db.WithContext(ctx).
		Model(&entity.AssetDomain{}).
		Where("id = ?", asset.ID).
		Update("manual_note", manualNote).Error
}

func (r *assetDomainRepository) assetDomainVulnerabilityStats(ctx context.Context, domain string) (assetDomainVulnerabilityStats, error) {
	var stats assetDomainVulnerabilityStats
	err := r.db.WithContext(ctx).
		Model(&entity.Vulnerability{}).
		Select(`COUNT(*) AS vulnerability_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'critical' THEN 1 ELSE 0 END), 0) AS critical_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'high' THEN 1 ELSE 0 END), 0) AS high_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'medium' THEN 1 ELSE 0 END), 0) AS medium_count,
			COALESCE(SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'low' THEN 1 ELSE 0 END), 0) AS low_count`).
		Where("asset_endpoint = ?", domain).
		Where("LOWER(COALESCE(status, '')) NOT IN ?", excludedAssetVulnerabilityStatuses).
		Scan(&stats).Error
	return stats, err
}

func (r *assetDomainRepository) joinDomainVulnerabilities(ctx context.Context, db *gorm.DB, domains []string) *gorm.DB {
	stats := r.db.WithContext(ctx).Table("manscan_vulnerabilities").
		Select(`asset_endpoint, COUNT(*) AS vulnerability_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'critical' THEN 1 ELSE 0 END) AS critical_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'high' THEN 1 ELSE 0 END) AS high_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'medium' THEN 1 ELSE 0 END) AS medium_count,
			SUM(CASE WHEN LOWER(COALESCE(severity, '')) = 'low' THEN 1 ELSE 0 END) AS low_count`)
	if domains != nil {
		stats = stats.Where("asset_endpoint IN ?", domains)
	}
	stats = stats.Where("asset_endpoint IS NOT NULL AND asset_endpoint <> ''").
		Where("LOWER(COALESCE(status, '')) NOT IN ?", excludedAssetVulnerabilityStatuses).
		Group("asset_endpoint")
	return db.Joins("LEFT JOIN (?) AS v ON v.asset_endpoint = a.domain", stats)
}

func (r *assetDomainRepository) joinDomainComponents(ctx context.Context, db *gorm.DB, domains []string) *gorm.DB {
	stats := r.db.WithContext(ctx).Table("manscan_asset_domain_service_assets").
		Select("domain, COUNT(*) AS component_count").
		Where("domain <> '' AND is_alive = ?", true).Group("domain")
	if domains != nil {
		stats = stats.Where("domain IN ?", domains)
	}
	return db.Joins("LEFT JOIN (?) AS c ON c.domain = a.domain", stats)
}

func (r *assetDomainRepository) applyListFilters(db *gorm.DB, query dto.ListAssetDomainsQuery) *gorm.DB {
	if keyword := strings.TrimSpace(query.Keyword); keyword != "" {
		like := "%" + escapeLikeValue(strings.ToLower(keyword)) + "%"
		db = db.Where(
			"(LOWER(COALESCE(a.domain, '')) LIKE ? OR LOWER(COALESCE(a.title, '')) LIKE ?)",
			like,
			like,
		)
	}
	if strings.TrimSpace(query.Owner) != "" {
		db = applyLikeAnyFilter(db, "a.owner", []string{query.Owner})
	}
	if strings.TrimSpace(query.Title) != "" {
		db = applyLikeAnyFilter(db, "a.title", []string{query.Title})
	}
	if strings.TrimSpace(query.Region) != "" {
		db = applyLikeAnyFilter(db, "a.region", []string{query.Region})
	}
	if strings.TrimSpace(query.AssetAddress) != "" {
		db = applyLikeAnyFilter(db, "a.domain", []string{query.AssetAddress})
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
	if query.HasComponent != nil {
		if *query.HasComponent {
			db = db.Where("COALESCE(c.component_count, 0) > 0")
		} else {
			db = db.Where("COALESCE(c.component_count, 0) = 0")
		}
	}
	if query.IsAlive != nil {
		db = db.Where("a.is_alive = ?", *query.IsAlive)
	}
	return db
}

func applyAssetRiskLevelFilter(db *gorm.DB, values []string) *gorm.DB {
	levels := normalizeFilterValues(values)
	if len(levels) == 0 {
		return db
	}

	conditions := make([]string, 0, len(levels))
	for _, level := range levels {
		switch level {
		case "critical":
			conditions = append(conditions, "COALESCE(v.critical_count, 0) > 0")
		case "high":
			conditions = append(conditions, "COALESCE(v.critical_count, 0) = 0 AND COALESCE(v.high_count, 0) > 0")
		case "medium":
			conditions = append(conditions, "COALESCE(v.critical_count, 0) = 0 AND COALESCE(v.high_count, 0) = 0 AND COALESCE(v.medium_count, 0) > 0")
		case "low":
			conditions = append(conditions, "COALESCE(v.critical_count, 0) = 0 AND COALESCE(v.high_count, 0) = 0 AND COALESCE(v.medium_count, 0) = 0 AND COALESCE(v.low_count, 0) > 0")
		case "info":
			conditions = append(conditions, "COALESCE(v.vulnerability_count, 0) = 0")
		}
	}
	if len(conditions) == 0 {
		return db
	}
	return db.Where("(" + strings.Join(conditions, " OR ") + ")")
}

func upsertAssetDomainServiceAssets(ctx context.Context, db *gorm.DB, observations []AssetDomainServiceAssetObservation, observedAt time.Time) error {
	const batchSize = 500
	for start := 0; start < len(observations); start += batchSize {
		end := start + batchSize
		if end > len(observations) {
			end = len(observations)
		}
		batch := observations[start:end]
		items := make([]map[string]interface{}, 0, end-start)
		for _, observation := range batch {
			items = append(items, map[string]interface{}{
				"domain":         observation.Domain,
				"app_name":       observation.AppName,
				"app_version":    nullableAssetDomainAppVersion(observation.AppVersion),
				"first_found_at": observedAt,
				"last_found_at":  observedAt,
				"is_alive":       true,
			})
		}
		if err := db.WithContext(ctx).
			Table("manscan_asset_domain_service_assets").
			Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "domain"}, {Name: "app_name"}},
				DoUpdates: clause.Assignments(map[string]interface{}{
					"last_found_at": observedAt,
					"is_alive":      true,
				}),
			}).
			Create(&items).Error; err != nil {
			return err
		}
		if err := updateAssetDomainServiceAssetVersions(ctx, db, batch); err != nil {
			return err
		}
	}
	return nil
}

func nullableAssetDomainAppVersion(version string) interface{} {
	if version == "" {
		return nil
	}
	return version
}

func updateAssetDomainServiceAssetVersions(ctx context.Context, db *gorm.DB, observations []AssetDomainServiceAssetObservation) error {
	var builder strings.Builder
	args := make([]interface{}, 0, len(observations)*3)
	builder.WriteString("CASE")
	for _, observation := range observations {
		if observation.AppVersion == "" {
			continue
		}
		builder.WriteString(" WHEN domain = ? AND app_name = ? THEN ?")
		args = append(args, observation.Domain, observation.AppName, observation.AppVersion)
	}
	if len(args) == 0 {
		return nil
	}
	builder.WriteString(" ELSE app_version END")

	domains := make([]string, 0, len(observations))
	appNames := make([]string, 0, len(observations))
	for _, observation := range observations {
		if observation.AppVersion == "" {
			continue
		}
		domains = append(domains, observation.Domain)
		appNames = append(appNames, observation.AppName)
	}
	return db.WithContext(ctx).
		Table("manscan_asset_domain_service_assets").
		Where("domain IN ? AND app_name IN ?", uniqueNonEmptyAssetDomains(domains), uniqueNonEmptyAssetDomains(appNames)).
		Update("app_version", gorm.Expr(builder.String(), args...)).Error
}

func markStaleAssetDomainServiceAssets(ctx context.Context, db *gorm.DB, observations []AssetDomainServiceAssetObservation, checkedDomains []string, observedAt time.Time) error {
	aliveAppsByDomain := make(map[string][]string)
	for _, observation := range observations {
		aliveAppsByDomain[observation.Domain] = append(aliveAppsByDomain[observation.Domain], observation.AppName)
	}

	for _, domain := range checkedDomains {
		query := db.WithContext(ctx).
			Table("manscan_asset_domain_service_assets").
			Where("domain = ? AND last_found_at < ?", domain, observedAt)
		if appNames := aliveAppsByDomain[domain]; len(appNames) > 0 {
			query = query.Where("app_name NOT IN ?", appNames)
		}
		if err := query.Update("is_alive", false).Error; err != nil {
			return err
		}
	}
	return nil
}

func upsertAliveAssetDomainObservations(ctx context.Context, db *gorm.DB, observations []AssetDomainObservation, observedAt time.Time) error {
	const batchSize = 500
	for start := 0; start < len(observations); start += batchSize {
		end := start + batchSize
		if end > len(observations) {
			end = len(observations)
		}
		batch := observations[start:end]
		items := make([]map[string]interface{}, 0, end-start)
		domains := make([]string, 0, end-start)
		for _, observation := range batch {
			domains = append(domains, observation.Domain)
			item := map[string]interface{}{
				"domain":           observation.Domain,
				"is_alive":         true,
				"first_alive_at":   observedAt,
				"last_alive_at":    observedAt,
				"region":           nil,
				"http_status_code": nil,
				"title":            nil,
				"request":          nil,
				"response":         nil,
			}
			if observation.Region != "" {
				item["region"] = observation.Region
			}
			if observation.HTTPStatusCode > 0 {
				item["http_status_code"] = observation.HTTPStatusCode
			}
			if observation.Title != "" {
				item["title"] = observation.Title
			}
			if observation.Request != "" {
				item["request"] = observation.Request
			}
			if observation.Response != "" {
				item["response"] = observation.Response
			}
			items = append(items, item)
		}
		if err := db.WithContext(ctx).
			Table("manscan_asset_domain").
			Clauses(clause.OnConflict{
				Columns: []clause.Column{{Name: "domain"}},
				DoUpdates: clause.Assignments(map[string]interface{}{
					"domain": gorm.Expr("domain"),
				}),
			}).
			Create(&items).Error; err != nil {
			return err
		}
		if err := db.WithContext(ctx).
			Model(&entity.AssetDomain{}).
			Where("domain IN ?", domains).
			Updates(map[string]interface{}{
				"is_alive":       true,
				"first_alive_at": gorm.Expr("COALESCE(first_alive_at, ?)", observedAt),
				"last_alive_at":  observedAt,
			}).Error; err != nil {
			return err
		}
		if err := updateAssetDomainObservationFields(ctx, db, batch, domains); err != nil {
			return err
		}
	}
	return nil
}

func syncAssetDomainTitleHistory(ctx context.Context, db *gorm.DB, observations []AssetDomainObservation, observedAt time.Time, markStale bool) error {
	observations = assetDomainObservationsWithTitle(observations)
	if len(observations) == 0 {
		return nil
	}

	items := make([]map[string]interface{}, 0, len(observations))
	for _, observation := range observations {
		items = append(items, map[string]interface{}{
			"domain":                 observation.Domain,
			"history_title":          observation.Title,
			"first_title_created_at": observedAt,
			"latest_title_alive_at":  observedAt,
			"is_alive":               true,
		})
	}
	if err := db.WithContext(ctx).
		Table("manscan_asset_domain_title_history").
		Clauses(clause.OnConflict{
			Columns: []clause.Column{{Name: "domain"}, {Name: "history_title"}},
			DoUpdates: clause.Assignments(map[string]interface{}{
				"latest_title_alive_at": observedAt,
				"is_alive":              true,
			}),
		}).
		Create(&items).Error; err != nil {
		return err
	}

	if markStale {
		for _, observation := range observations {
			if err := db.WithContext(ctx).
				Model(&entity.AssetDomainTitleHistory{}).
				Where("domain = ? AND history_title <> ?", observation.Domain, observation.Title).
				Update("is_alive", false).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

func markStaleAssetDomainTitleHistories(ctx context.Context, db *gorm.DB, domains []string) error {
	domains = uniqueNonEmptyAssetDomains(domains)
	if len(domains) == 0 {
		return nil
	}
	return db.WithContext(ctx).
		Model(&entity.AssetDomainTitleHistory{}).
		Where("domain IN ?", domains).
		Update("is_alive", false).Error
}

func assetDomainObservationsWithTitle(values []AssetDomainObservation) []AssetDomainObservation {
	result := make([]AssetDomainObservation, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value.Domain = strings.TrimSpace(value.Domain)
		value.Title = strings.TrimSpace(value.Title)
		if value.Domain == "" || value.Title == "" {
			continue
		}
		key := value.Domain + "\x00" + value.Title
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, value)
	}
	return result
}

func updateAssetDomainObservationFields(ctx context.Context, db *gorm.DB, observations []AssetDomainObservation, domains []string) error {
	updates := map[string]interface{}{}
	if expr, ok := buildAssetDomainCaseExpr(observations, "http_status_code", func(observation AssetDomainObservation) (interface{}, bool) {
		if observation.HTTPStatusCode == 0 {
			return nil, false
		}
		return observation.HTTPStatusCode, true
	}); ok {
		updates["http_status_code"] = expr
	}
	if expr, ok := buildAssetDomainCaseExpr(observations, "region", func(observation AssetDomainObservation) (interface{}, bool) {
		if observation.Region == "" {
			return nil, false
		}
		return observation.Region, true
	}); ok {
		updates["region"] = expr
	}
	if expr, ok := buildAssetDomainCaseExpr(observations, "title", func(observation AssetDomainObservation) (interface{}, bool) {
		if observation.Title == "" {
			return nil, false
		}
		return observation.Title, true
	}); ok {
		updates["title"] = expr
	}
	if expr, ok := buildAssetDomainCaseExpr(observations, "request", func(observation AssetDomainObservation) (interface{}, bool) {
		if observation.Request == "" {
			return nil, false
		}
		return observation.Request, true
	}); ok {
		updates["request"] = expr
	}
	if expr, ok := buildAssetDomainCaseExpr(observations, "response", func(observation AssetDomainObservation) (interface{}, bool) {
		if observation.Response == "" {
			return nil, false
		}
		return observation.Response, true
	}); ok {
		updates["response"] = expr
	}
	if len(updates) == 0 {
		return nil
	}
	return db.WithContext(ctx).
		Model(&entity.AssetDomain{}).
		Where("domain IN ?", domains).
		Updates(updates).Error
}

func buildAssetDomainCaseExpr(observations []AssetDomainObservation, column string, valueOf func(AssetDomainObservation) (interface{}, bool)) (clause.Expr, bool) {
	var builder strings.Builder
	args := make([]interface{}, 0, len(observations)*2)
	builder.WriteString("CASE domain")
	for _, observation := range observations {
		value, ok := valueOf(observation)
		if !ok {
			continue
		}
		builder.WriteString(" WHEN ? THEN ?")
		args = append(args, observation.Domain, value)
	}
	if len(args) == 0 {
		return gorm.Expr(column), false
	}
	builder.WriteString(" ELSE ")
	builder.WriteString(column)
	builder.WriteString(" END")
	return gorm.Expr(builder.String(), args...), true
}

func assetDomainDifference(values, excludes []string) []string {
	excluded := make(map[string]struct{}, len(excludes))
	for _, value := range excludes {
		value = strings.TrimSpace(value)
		if value != "" {
			excluded[value] = struct{}{}
		}
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := excluded[value]; ok {
			continue
		}
		result = append(result, value)
	}
	return result
}

func assetDomainObservationDomains(observations []AssetDomainObservation) []string {
	result := make([]string, 0, len(observations))
	for _, observation := range observations {
		domain := strings.TrimSpace(observation.Domain)
		if domain != "" {
			result = append(result, domain)
		}
	}
	return result
}

func uniqueAssetDomainObservations(values []AssetDomainObservation) []AssetDomainObservation {
	result := make([]AssetDomainObservation, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value.Domain = strings.TrimSpace(value.Domain)
		if value.Domain == "" {
			continue
		}
		if _, ok := seen[value.Domain]; ok {
			continue
		}
		seen[value.Domain] = struct{}{}
		result = append(result, value)
	}
	return result
}

func uniqueNonEmptyAssetDomains(values []string) []string {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func uniqueAssetDomainServiceAssetObservations(values []AssetDomainServiceAssetObservation) []AssetDomainServiceAssetObservation {
	result := make([]AssetDomainServiceAssetObservation, 0, len(values))
	seen := make(map[string]int, len(values))
	for _, value := range values {
		value.Domain = strings.TrimSpace(value.Domain)
		value.AppName = strings.TrimSpace(value.AppName)
		value.AppVersion = strings.TrimSpace(value.AppVersion)
		value.PortProtocol = strings.ToLower(strings.TrimSpace(value.PortProtocol))
		if value.Domain == "" || value.AppName == "" {
			continue
		}
		key := value.Domain + "\x00" + value.AppName
		if index, ok := seen[key]; ok {
			if result[index].AppVersion == "" && value.AppVersion != "" {
				result[index].AppVersion = value.AppVersion
			}
			if result[index].PortProtocol == "" && value.PortProtocol != "" {
				result[index].PortProtocol = value.PortProtocol
			}
			continue
		}
		seen[key] = len(result)
		result = append(result, value)
	}
	return result
}

func uniqueNonEmptyAssetDomainNetworkItems(values []AssetDomainNetworkItem) []AssetDomainNetworkItem {
	result := make([]AssetDomainNetworkItem, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value.ItemName = strings.TrimSpace(value.ItemName)
		value.SmallCategory = strings.TrimSpace(value.SmallCategory)
		if value.ItemName == "" {
			continue
		}
		if _, ok := seen[value.ItemName]; ok {
			continue
		}
		seen[value.ItemName] = struct{}{}
		result = append(result, value)
	}
	return result
}
