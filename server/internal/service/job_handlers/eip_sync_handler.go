package job_handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

// EIPSyncJobType 同步外网售卖 EIP 到禁扫配置。
const EIPSyncJobType = "eip.scan_disabled.sync"

const (
	eipSmallCategory = "外网EIP对外售卖"
	eipBigCategory   = "scanDisabled"
	eipStatus        = "enabled"
)

type eipSyncHandler struct {
	platformURL string
	repository  repository.AssetConfigCenterSyncRepository
	apiKeys     service.ThirdPartyAPIKeyService
	rateLimiter service.APIKeyRateLimiter
	clientFn    func(string, string) (*eipClient, error)
}

// NewEIPSyncHandler 创建全量分页、成功后原子同步的 EIP 定时任务。
func NewEIPSyncHandler(platformURL string, repo repository.AssetConfigCenterSyncRepository, apiKeys service.ThirdPartyAPIKeyService, rateLimiter service.APIKeyRateLimiter) service.JobHandler {
	return &eipSyncHandler{platformURL: strings.TrimSpace(platformURL), repository: repo, apiKeys: apiKeys, rateLimiter: rateLimiter, clientFn: newEIPClient}
}

func (h *eipSyncHandler) Type() string { return EIPSyncJobType }

func (h *eipSyncHandler) Validate(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var config map[string]json.RawMessage
	if err := json.Unmarshal(raw, &config); err != nil || config == nil || len(config) != 0 {
		return errors.New("EIP 同步任务 config_json 必须为 {}；平台地址来自本地配置，令牌使用任务关联的 api_key_id")
	}
	return nil
}

func (h *eipSyncHandler) Execute(ctx context.Context, job entity.ScheduledJob, _ entity.ScheduledJobRun, progress service.ProgressReporter) error {
	if err := h.Validate(json.RawMessage(job.ConfigJSON)); err != nil {
		return err
	}
	if h.repository == nil {
		return errors.New("EIP 同步仓储不可用")
	}
	if job.APIKeyID == nil || *job.APIKeyID <= 0 {
		return errors.New("EIP 同步任务必须配置有效的 api_key_id")
	}
	platform, err := url.Parse(h.platformURL)
	if err != nil || platform == nil || (platform.Scheme != "http" && platform.Scheme != "https") || platform.Hostname() == "" ||
		platform.User != nil || (platform.Path != "" && platform.Path != "/") || platform.RawQuery != "" || platform.ForceQuery || platform.Fragment != "" {
		return errors.New("请在服务端配置 eip.platform_url 为 EIP 平台的 HTTP(S) 根地址")
	}
	if h.apiKeys == nil || h.rateLimiter == nil {
		return errors.New("EIP 密钥服务或共享限流服务不可用")
	}
	apiKeyID := *job.APIKeyID
	key, err := h.apiKeys.GetPlaintext(ctx, apiKeyID)
	if err != nil {
		return fmt.Errorf("读取 EIP API Key 失败: %w", err)
	}
	if key == nil {
		return errors.New("EIP 平台 API Key 为空")
	}
	// 请求始终发往本地配置的指定平台，不使用数据库中可变的地址构造请求。
	client, err := h.clientFn(strings.TrimSuffix(h.platformURL, "/")+eipAPIPath, key.Key)
	if err != nil {
		return err
	}
	client.beforeRequest = func(ctx context.Context) error { return h.rateLimiter.Wait(ctx, apiKeyID) }
	ips, err := fetchAllEIPs(ctx, client, progress)
	if err != nil {
		return err
	}
	if err := reportProgress(ctx, progress, int64(len(ips)), int64(len(ips)), "syncing", "已获取全部 EIP，正在事务内同步禁扫配置"); err != nil {
		return err
	}
	created, updated, deleted, err := h.sync(ctx, ips)
	if err != nil {
		return fmt.Errorf("同步 EIP 禁扫配置失败，事务已回滚: %w", err)
	}
	return reportProgress(ctx, progress, int64(len(ips)), int64(len(ips)), "finished",
		fmt.Sprintf("EIP 同步完成：去重 IP %d 个，新增 %d 条，更新 %d 条，删除 %d 条", len(ips), created, updated, deleted))
}

func fetchAllEIPs(ctx context.Context, client *eipClient, progress service.ProgressReporter) ([]string, error) {
	ips := make(map[string]struct{})
	seenIDs := make(map[string]struct{})
	seenPages := make(map[string]struct{})
	total, pageSize, processed := -1, 0, 0
	for pageNo := 1; ; pageNo++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := reportProgress(ctx, progress, int64(processed), int64(max(total, 0)), "fetching", fmt.Sprintf("正在获取 EIP 第 %d 页", pageNo)); err != nil {
			return nil, err
		}
		response, err := client.list(ctx, pageNo)
		if err != nil {
			return nil, fmt.Errorf("获取 EIP 第 %d 页失败: %w", pageNo, err)
		}
		p := response.Page
		if p.TotalCount == nil || *p.TotalCount < 0 || *p.TotalCount > eipMaxRecords ||
			p.PageNo != pageNo || p.PageSize <= 0 || p.PageSize > eipPageSize || response.Data == nil {
			return nil, fmt.Errorf("EIP 第 %d 页分页信息或数据不完整，保留原有配置", pageNo)
		}
		if pageNo == 1 {
			total, pageSize = *p.TotalCount, p.PageSize
		} else if total != *p.TotalCount || pageSize != p.PageSize {
			return nil, errors.New("EIP 分页期间总量或页大小变化，保留原有配置，请重试")
		}
		if len(response.Data) != min(pageSize, total-processed) {
			return nil, fmt.Errorf("EIP 第 %d 页记录数与分页信息不符，保留原有配置", pageNo)
		}
		pageIPs := make([]string, 0, len(response.Data))
		for index, item := range response.Data {
			ip, err := netip.ParseAddr(strings.TrimSpace(item.EIP))
			if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
				return nil, fmt.Errorf("EIP 第 %d 页第 %d 条 IP 无效，保留原有配置", pageNo, index+1)
			}
			if item.ID != "" {
				if _, exists := seenIDs[item.ID]; exists {
					return nil, errors.New("EIP 分页出现重复记录 ID，保留原有配置，请重试")
				}
				seenIDs[item.ID] = struct{}{}
			}
			value := ip.Unmap().String()
			ips[value] = struct{}{}
			pageIPs = append(pageIPs, value)
		}
		// 防止上游忽略页码却回显正确元数据，导致不完整结果触发删除。
		sort.Strings(pageIPs)
		signature := strings.Join(pageIPs, ",")
		if _, exists := seenPages[signature]; exists {
			return nil, errors.New("EIP 接口返回重复分页，保留原有配置，请重试")
		}
		seenPages[signature] = struct{}{}
		processed += len(response.Data)
		if processed == total {
			break
		}
	}
	result := make([]string, 0, len(ips))
	for ip := range ips {
		result = append(result, ip)
	}
	sort.Strings(result)
	return result, nil
}

// sync 只在已确认完整的快照上编排事务；不改写已有 description。
func (h *eipSyncHandler) sync(ctx context.Context, ips []string) (created, updated int, deleted int64, err error) {
	err = h.repository.WithTransaction(ctx, func(repo repository.AssetConfigCenterSyncRepository) error {
		existing, err := repo.ListBySmallCategory(ctx, eipSmallCategory)
		if err != nil {
			return err
		}
		wanted := make(map[string]struct{}, len(ips))
		for _, ip := range ips {
			wanted[ip] = struct{}{}
		}
		present := make(map[string]struct{}, len(existing))
		var updateIDs, deleteIDs []int64
		for _, item := range existing {
			if _, ok := wanted[item.ItemName]; !ok {
				deleteIDs = append(deleteIDs, item.ID)
				continue
			}
			present[item.ItemName] = struct{}{}
			if item.BigCategory != eipBigCategory || item.Status != eipStatus {
				updateIDs = append(updateIDs, item.ID)
			}
		}
		var additions []entity.AssetConfigCenter
		for _, ip := range ips {
			if _, ok := present[ip]; !ok {
				additions = append(additions, entity.AssetConfigCenter{ItemName: ip, BigCategory: eipBigCategory, SmallCategory: eipSmallCategory, Status: eipStatus})
			}
		}
		// 普通 INSERT 保留数据库唯一约束；跨小分类冲突时整批回滚，不抢占其他分类。
		if err := repo.CreateBatch(ctx, additions); err != nil {
			return err
		}
		if err := repo.UpdateCategoryStatus(ctx, eipSmallCategory, updateIDs, eipBigCategory, eipStatus); err != nil {
			return err
		}
		deleted, err = repo.DeleteBySmallCategoryIDs(ctx, eipSmallCategory, deleteIDs)
		if err != nil {
			return err
		}
		created, updated = len(additions), len(updateIDs)
		return ctx.Err()
	})
	return
}

var _ service.JobHandler = (*eipSyncHandler)(nil)
