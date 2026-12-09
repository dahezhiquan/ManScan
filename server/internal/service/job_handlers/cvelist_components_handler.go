package job_handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

// CVEListComponentsJobType 从 CNA 同步明确受影响的产品及完整版本规则。
const CVEListComponentsJobType = "cvelist_components.sync"

const cvelistCheckpointVersion = 4

type cvelistComponentsHandler struct {
	apiKeys     service.ThirdPartyAPIKeyService
	rateLimiter service.APIKeyRateLimiter
	rootDir     string
	repo        repository.CVEListComponentsRepository
	gate        chan struct{}
	sourceFn    cvelistSourceFactory
}

type cvelistConfig struct {
	Source            string `json:"source"`
	BatchSize         int    `json:"batch_size"`
	WriteBatchSize    int    `json:"write_batch_size,omitempty"`
	Concurrency       int    `json:"concurrency"`
	RequestsPerSecond int    `json:"requests_per_second"`
}

type cvelistStats struct {
	Processed     int   `json:"processed"`
	Created       int   `json:"created"`
	Deleted       int64 `json:"deleted"`
	Unchanged     int   `json:"unchanged"`
	Rejected      int   `json:"rejected"`
	EmptyProducts int   `json:"empty_products"`
	NotAffected   int   `json:"not_affected"`
	InvalidIDs    int   `json:"invalid_ids"`
}

type cvelistCheckpoint struct {
	// Per-execution successes are not persisted: prior runs must not mask all-failed retries.
	runSucceeded    int
	ProgressCurrent int64                `json:"progress_current"`
	ProgressTotal   int64                `json:"progress_total"`
	Archive         *cvelistArchiveAsset `json:"archive,omitempty"`
	Complete        bool                 `json:"complete"`
	Version         int                  `json:"version"`
	After           string               `json:"after"`
	Failures        map[string]string    `json:"failures"`
	Stats           cvelistStats         `json:"stats"`
}

// NewCVEListComponentsHandler 创建可恢复的全量 CVE 组件同步任务。
func NewCVEListComponentsHandler(rootDir string, repo repository.CVEListComponentsRepository, apiKeys service.ThirdPartyAPIKeyService, rateLimiter service.APIKeyRateLimiter) service.JobHandler {
	return &cvelistComponentsHandler{rootDir: rootDir, repo: repo, apiKeys: apiKeys, rateLimiter: rateLimiter, gate: make(chan struct{}, 1), sourceFn: prepareCvelistArchive}
}

func (h *cvelistComponentsHandler) Type() string { return CVEListComponentsJobType }

func parseCvelistConfig(raw json.RawMessage) (cvelistConfig, error) {
	cfg := cvelistConfig{Source: "remote", BatchSize: 500, WriteBatchSize: cvelistDefaultWriteBatchSize, Concurrency: 4, RequestsPerSecond: 2}
	if len(raw) == 0 {
		raw = json.RawMessage(`{}`)
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || !json.Valid(raw) {
		return cfg, errors.New("任务配置必须为 JSON 对象")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("解析 cvelist 配置失败: %w", err)
	}
	if cfg.BatchSize < 1 || cfg.WriteBatchSize < 1 || cfg.Concurrency < 1 || cfg.RequestsPerSecond < 1 || cfg.RequestsPerSecond > 10 {
		return cfg, errors.New("batch_size、write_batch_size、concurrency 必须为正整数，requests_per_second 范围 1-10")
	}
	if cfg.Source != "remote" && cfg.Source != "local" {
		return cfg, errors.New("source 必须为 remote 或 local")
	}

	return cfg, nil
}

func (h *cvelistComponentsHandler) Validate(raw json.RawMessage) error {
	_, err := parseCvelistConfig(raw)
	return err
}

func (h *cvelistComponentsHandler) Execute(ctx context.Context, job entity.ScheduledJob, run entity.ScheduledJobRun, progress service.ProgressReporter) error {
	cfg, err := parseCvelistConfig(json.RawMessage(job.ConfigJSON))
	if err != nil {
		return err
	}
	if job.ID <= 0 || run.ID <= 0 || h.repo == nil {
		return errors.New("任务或仓储未初始化")
	}
	select {
	case h.gate <- struct{}{}:
		defer func() { <-h.gate }()
	default:
		return errors.New("已有 cvelist 组件同步正在执行")
	}
	return h.repo.WithSyncLock(ctx, func(repo repository.CVEListComponentsRepository) error {
		return h.executeLocked(ctx, repo, job, run, cfg, progress)
	})
}

// githubAccess 只使用任务明确关联的 GitHub Key，不自动选择其他任务的凭据。
func (h *cvelistComponentsHandler) githubAccess(ctx context.Context, id *int64) (cvelistGitHubAccess, error) {
	if id == nil {
		return cvelistGitHubAccess{}, nil
	}
	if *id <= 0 || h.apiKeys == nil || h.rateLimiter == nil {
		return cvelistGitHubAccess{}, errors.New("GitHub API Key ID 无效或密钥/限流服务未初始化")
	}
	item, err := h.apiKeys.Get(ctx, *id)
	if err != nil {
		return cvelistGitHubAccess{}, fmt.Errorf("读取 GitHub API Key 配置失败: %w", err)
	}
	if item == nil {
		return cvelistGitHubAccess{}, errors.New("GitHub API Key 配置不存在")
	}
	u, err := url.Parse(strings.TrimSpace(item.PlatformURL))
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") ||
		(!strings.EqualFold(u.Hostname(), "github.com") && !strings.EqualFold(u.Hostname(), "api.github.com") && !strings.EqualFold(u.Hostname(), "www.github.com")) {
		return cvelistGitHubAccess{}, errors.New("api_key_id 必须关联 HTTPS GitHub 平台的 API Key")
	}
	plaintext, err := h.apiKeys.GetPlaintext(ctx, *id)
	if err != nil {
		return cvelistGitHubAccess{}, fmt.Errorf("读取 GitHub API Key 失败: %w", err)
	}
	if plaintext == nil || strings.TrimSpace(plaintext.Key) == "" || len(plaintext.Key) > 512 || strings.IndexFunc(plaintext.Key, unicode.IsControl) >= 0 {
		return cvelistGitHubAccess{}, errors.New("GitHub API Key 为空或格式不合法")
	}
	keyID := *id
	return cvelistGitHubAccess{token: plaintext.Key, beforeRequest: func(ctx context.Context) error {
		return h.rateLimiter.Wait(ctx, keyID)
	}}, nil
}

func (h *cvelistComponentsHandler) executeLocked(ctx context.Context, repo repository.CVEListComponentsRepository, job entity.ScheduledJob, run entity.ScheduledJobRun, cfg cvelistConfig, progress service.ProgressReporter) (resultErr error) {
	var access cvelistGitHubAccess
	var err error
	if cfg.Source == "remote" {
		access, err = h.githubAccess(ctx, job.APIKeyID)
		if err != nil {
			return err
		}
	}
	dir := filepath.Join(h.rootDir, "data", "tmp", "cvelist_components")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	checkpointPath := filepath.Join(dir, fmt.Sprintf("job-%d.checkpoint.json", job.ID))
	state, err := readCvelistCheckpoint(checkpointPath)
	if err != nil {
		return err
	}
	archivePath := filepath.Join(dir, fmt.Sprintf("job-%d.archive.zip", job.ID))
	var source cvelistComponentSource
	var asset *cvelistArchiveAsset
	if cfg.Source == "local" {
		source, asset, err = h.prepareLocalArchive(ctx, job.ID, progress)
	} else {
		source, asset, err = h.sourceFn(ctx, archivePath, state.Archive, cfg.RequestsPerSecond, progress, access)
	}
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, source.close()) }()
	// Only identical verified bytes may resume an unfinished processing cursor.
	newCycle := state.Complete || state.Version < cvelistCheckpointVersion || state.Archive == nil ||
		state.Archive.SHA256 == "" || state.Archive.SHA256 != asset.SHA256
	if newCycle {
		state.After = ""
		state.Stats = cvelistStats{}
		state.Complete = false
	}
	state.Version = cvelistCheckpointVersion
	state.Archive = asset
	state.ProgressCurrent, state.ProgressTotal = 0, 0
	var total, remaining int64
	if err := runCvelistOperation(ctx, progress, state, "counting", "正在统计待同步 CVE 总数", func(ctx context.Context) error {
		var err error
		total, remaining, err = repo.CountIDs(ctx, state.After)
		return err
	}); err != nil {
		return fmt.Errorf("统计 CVE 同步总数失败: %w", err)
	}
	state.ProgressTotal = total
	resumeCurrent := total - remaining
	state.ProgressCurrent = 0
	retryIDs := make([]string, 0, len(state.Failures))
	for id := range state.Failures {
		if !cvelistIDPattern.MatchString(id) {
			delete(state.Failures, id)
			continue
		}
		retryIDs = append(retryIDs, id)
	}
	var eligibleRetries []string
	for start := 0; start < len(retryIDs); start += 500 {
		part := retryIDs[start:min(start+500, len(retryIDs))]
		var records []entity.VulnerabilityIntelligenceRecord
		if err := runCvelistOperation(ctx, progress, state, "counting", "正在批量检查失败重试编号", func(ctx context.Context) error {
			var err error
			records, err = repo.ListRecordStates(ctx, part, false)
			return err
		}); err != nil {
			return err
		}
		eligible := cvelistEligibleIDs(records)
		for _, id := range part {
			if !eligible[id] {
				delete(state.Failures, id)
				continue
			}
			// Retried IDs before the cursor are pending again, not completed work.
			if id <= state.After {
				resumeCurrent--
			}
			eligibleRetries = append(eligibleRetries, id)
		}
	}
	retryIDs = eligibleRetries
	state.ProgressCurrent = max(0, resumeCurrent)
	if err := writeCvelistJSON(checkpointPath, state); err != nil {
		return err
	}
	if err := reportCvelistProgress(ctx, progress, state, "syncing"); err != nil {
		return err
	}
	sort.Strings(retryIDs)
	retried := make(map[string]bool, len(retryIDs))
	for _, id := range retryIDs {
		retried[id] = true
	}
	for start := 0; start < len(retryIDs); {
		end := start + min(cfg.BatchSize, len(retryIDs)-start)
		if err := h.processBatch(ctx, repo, source, retryIDs[start:end], cfg.Concurrency, cfg.WriteBatchSize, state, progress); err != nil {
			return err
		}
		if err := writeCvelistJSON(checkpointPath, state); err != nil {
			return err
		}
		start = end
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var ids []string
		if err := runCvelistOperation(ctx, progress, state, "querying", "正在读取下一批 CVE 编号", func(ctx context.Context) error {
			var err error
			ids, err = repo.ListIDs(ctx, state.After, cfg.BatchSize)
			return err
		}); err != nil {
			return err
		}
		if len(ids) == 0 {
			break
		}
		pending := ids
		if len(retried) > 0 {
			pending = make([]string, 0, len(ids))
			for _, id := range ids {
				if !retried[id] {
					pending = append(pending, id)
				}
			}
		}
		if err := h.processBatch(ctx, repo, source, pending, cfg.Concurrency, cfg.WriteBatchSize, state, progress); err != nil {
			return err
		}
		state.After = ids[len(ids)-1]
		if err := writeCvelistJSON(checkpointPath, state); err != nil {
			return err
		}
	}
	state.Complete = true
	// Concurrent record updates can change eligibility after the initial count.
	state.ProgressTotal = state.ProgressCurrent
	if err := writeCvelistJSON(checkpointPath, state); err != nil {
		return err
	}
	outputName := fmt.Sprintf("run-%d.json", run.ID)
	if err := writeCvelistJSON(filepath.Join(dir, outputName), state); err != nil {
		return err
	}
	if reporter, ok := progress.(service.OutputReporter); ok {
		if err := reporter.SetOutputPath(ctx, filepath.ToSlash(filepath.Join("data", "tmp", "cvelist_components", outputName))); err != nil {
			return err
		}
	}
	if err := reportCvelistProgress(ctx, progress, state, "finished"); err != nil {
		return err
	}
	if len(state.Failures) > 0 && state.runSucceeded == 0 {
		return fmt.Errorf("%d 个 CVE 同步失败，断点及失败明细已保留，下次先重试失败项", len(state.Failures))
	}
	return nil
}

func (h *cvelistComponentsHandler) processBatch(ctx context.Context, repo repository.CVEListComponentsRepository, source cvelistComponentSource, ids []string, concurrency, writeBatchSize int, state *cvelistCheckpoint, progress service.ProgressReporter) error {
	work := make(chan string, len(ids))
	queued := 0
	// Eligibility is checked in bulk inside each write transaction.
	for _, id := range ids {
		if !cvelistIDPattern.MatchString(id) {
			state.Stats.InvalidIDs++
			state.ProgressCurrent++
			delete(state.Failures, id)
			continue
		}
		work <- id
		queued++
	}
	close(work)
	fetchCtx, cancel := context.WithCancel(ctx)
	// Allocate workers and buffers only for entries actually queued in this batch.
	workerCount := min(concurrency, queued)
	results := make(chan cvelistSyncResult, min(workerCount, cvelistResultBufferSize))
	var workers sync.WaitGroup
	for n := 0; n < workerCount; n++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for id := range work {
				if fetchCtx.Err() != nil {
					return
				}
				snapshot, err := source.fetch(fetchCtx, id)
				select {
				case results <- cvelistSyncResult{id: id, snapshot: snapshot, err: err}:
				case <-fetchCtx.Done():
					return
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(results); close(done) }()
	defer func() { cancel(); <-done }()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	completed := 0
	pending := make([]cvelistSyncResult, 0, min(writeBatchSize, queued))
	var commit func([]cvelistSyncResult, int) error
	commit = func(items []cvelistSyncResult, parentSize int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		message := fmt.Sprintf("正在批量提交 %d 个 CVE；本批已处理 %d/%d", len(items), completed, queued)
		if parentSize > 0 {
			message = fmt.Sprintf("批量写入失败，正在二分重试：上一组 %d 个，本组 %d 个 CVE；本批已处理 %d/%d", parentSize, len(items), completed, queued)
		}
		var committed []cvelistSyncResult
		err := runCvelistOperation(ctx, progress, state, "writing", message, func(ctx context.Context) error {
			var err error
			committed, err = syncCvelistBatch(ctx, repo, items)
			return err
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Only split failed transactions; successful siblings stay committed.
			// Cancellation and reporter failures must not trigger data retries.
			var progressErr *cvelistProgressError
			if errors.As(err, &progressErr) {
				return err
			}
			if len(items) > 1 {
				mid := len(items) / 2
				if err := commit(items[:mid], len(items)); err != nil {
					return err
				}
				return commit(items[mid:], len(items))
			}
			item := items[0]
			item.err = err
			recordCvelistResult(state, item)
			completed++
		} else {
			for _, item := range committed {
				recordCvelistResult(state, item)
				completed++
			}
		}
		return reportCvelistProgress(ctx, progress, state, "syncing")
	}
	flush := func() error {
		if len(pending) == 0 {
			return nil
		}
		if err := commit(pending, 0); err != nil {
			return err
		}
		pending = pending[:0]
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := flush(); err != nil {
				return err
			}
			if err := reportProgress(ctx, progress, state.ProgressCurrent, max(state.ProgressCurrent, state.ProgressTotal), "fetching", fmt.Sprintf("%s；本批已处理 %d/%d 个 CVE ZIP 条目；本轮累计已提交新增组件 %d", cvelistProgressSummary(state), completed, queued, state.Stats.Created)); err != nil {
				return err
			}
		case result, ok := <-results:
			if !ok {
				if err := flush(); err != nil {
					return err
				}
				return reportCvelistProgress(ctx, progress, state, "syncing")
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if result.err != nil {
				recordCvelistResult(state, result)
				completed++
				continue
			}
			pending = append(pending, result)
			if len(pending) >= writeBatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
}

func cvelistEligible(records []entity.VulnerabilityIntelligenceRecord) bool {
	if len(records) == 0 {
		return false
	}
	for _, r := range records {
		if r.VulnStatus != nil && strings.EqualFold(strings.TrimSpace(*r.VulnStatus), "rejected") {
			return false
		}
	}
	return true
}

// syncCvelistSnapshot 在服务层编排单个 CVE 的原子替换，保留其他来源。
func syncCvelistSnapshot(ctx context.Context, repo repository.CVEListComponentsRepository, id string, snapshot *cvelistSnapshot) (created int, deleted int64, err error) {
	results, err := syncCvelistBatch(ctx, repo, []cvelistSyncResult{{id: id, snapshot: snapshot}})
	if err != nil {
		return 0, 0, err
	}
	return results[0].created, results[0].deleted, nil
}

func reportCvelistProgress(ctx context.Context, progress service.ProgressReporter, state *cvelistCheckpoint, phase string) error {
	s := state.Stats
	message := fmt.Sprintf("%s；累计处理次数 %d，本轮累计已提交新增组件 %d，删除 %d，未变化 %d，rejected %d，空产品 %d，无明确影响 %d，无效编号 %d，失败 %d", cvelistProgressSummary(state), s.Processed, s.Created, s.Deleted, s.Unchanged, s.Rejected, s.EmptyProducts, s.NotAffected, s.InvalidIDs, len(state.Failures))
	if phase == "finished" && len(state.Failures) > 0 && state.runSucceeded > 0 {
		message += fmt.Sprintf("；任务部分成功，本次成功处理 %d 个 CVE；失败明细已保留，下次先重试失败项", state.runSucceeded)
	}
	return reportProgress(ctx, progress, state.ProgressCurrent, max(state.ProgressCurrent, state.ProgressTotal), phase,
		message)
}

func cvelistProgressSummary(state *cvelistCheckpoint) string {
	total := max(state.ProgressCurrent, state.ProgressTotal)
	if total == 0 {
		return "总体已处理 0/0 个 CVE（无待处理记录）"
	}
	return fmt.Sprintf("总体已处理 %d/%d 个 CVE（%.1f%%）", state.ProgressCurrent, total, float64(state.ProgressCurrent)*100/float64(total))
}

func readCvelistCheckpoint(path string) (*cvelistCheckpoint, error) {
	state := &cvelistCheckpoint{Version: cvelistCheckpointVersion, Failures: make(map[string]string)}
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, state); err != nil {
		return nil, fmt.Errorf("cvelist 断点损坏: %w", err)
	}
	if (state.Version < 1 || state.Version > cvelistCheckpointVersion) || state.Failures == nil {
		return nil, errors.New("cvelist 断点格式不支持")
	}
	return state, nil
}

func writeCvelistJSON(path string, value any) (err error) {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(path), ".cvelist-*.tmp")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		if removeErr := os.Remove(temporary); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
	}()
	if _, err = file.Write(body); err != nil {
		return errors.Join(err, file.Close())
	}
	if err = file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	if err = file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

var _ service.JobHandler = (*cvelistComponentsHandler)(nil)
