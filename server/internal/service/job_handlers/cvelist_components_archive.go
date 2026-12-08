package job_handlers

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"ManScan/server/internal/service"
	"golang.org/x/time/rate"
)

const cvelistArchiveMaxBytes int64 = service.ScheduledJobArchiveMaxBytes
const cvelistRecordMaxBytes = 16 << 20

var cvelistFullAssetPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}_all_CVEs_at_midnight\.zip(\.zip)?$`)
var cvelistReleasePattern = regexp.MustCompile(`^cve_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{4}Z$`)

type cvelistComponentSource interface {
	fetch(context.Context, string) (*cvelistSnapshot, error)
	close() error
}

type cvelistSourceFactory func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error)

// Archive identity is task checkpoint metadata, not a component-table timestamp.
type cvelistArchiveAsset struct {
	Source  string `json:"source,omitempty"`
	Release string `json:"release"`
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Digest  string `json:"digest,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

func (a *cvelistArchiveAsset) validate() error {
	if a == nil || !cvelistReleasePattern.MatchString(a.Release) || !cvelistFullAssetPattern.MatchString(a.Name) || a.ID <= 0 || a.Size <= 0 || a.Size > cvelistArchiveMaxBytes {
		return errors.New("CVE 全量 ZIP 元数据不合法或超过 8 GiB")
	}
	if a.Digest != "" {
		if !strings.HasPrefix(a.Digest, "sha256:") || !validCvelistSHA(strings.TrimPrefix(a.Digest, "sha256:")) {
			return errors.New("CVE ZIP digest 格式不支持")
		}
	}
	if a.SHA256 != "" && !validCvelistSHA(a.SHA256) {
		return errors.New("CVE ZIP 缓存摘要不合法")
	}
	return nil
}

func validCvelistSHA(value string) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == sha256.Size
}

func (a *cvelistArchiveAsset) downloadURL() string {
	return "https://github.com/CVEProject/cvelistV5/releases/download/" + a.Release + "/" + a.Name
}

// cvelistGitHubAccess 仅在内存中传递凭据，不写入断点或任务产出。
type cvelistGitHubAccess struct {
	token         string
	beforeRequest func(context.Context) error
}

type cvelistArchiveClient struct {
	access     cvelistGitHubAccess
	httpClient *http.Client
	progress   *githubTreeProgress
	limiter    *rate.Limiter
}

func prepareCvelistArchive(ctx context.Context, archivePath string, previous *cvelistArchiveAsset, requestsPerSecond int, reporter service.ProgressReporter, access cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
	c := &cvelistArchiveClient{
		access:     access,
		httpClient: &http.Client{Timeout: 2 * time.Hour},
		progress:   &githubTreeProgress{reporter: reporter, directory: "CVE 全量 ZIP"},
		limiter:    rate.NewLimiter(rate.Limit(requestsPerSecond), 1),
	}
	return c.prepare(ctx, archivePath, previous)
}

func (c *cvelistArchiveClient) prepare(ctx context.Context, archivePath string, previous *cvelistArchiveAsset) (cvelistComponentSource, *cvelistArchiveAsset, error) {
	var asset *cvelistArchiveAsset
	if err := c.retry(ctx, "获取最新 Release 全量 ZIP 元数据", func(ctx context.Context) error {
		var err error
		asset, err = c.latest(ctx)
		return err
	}); err != nil {
		return nil, nil, err
	}
	// Compare actual local bytes with the latest digest, rather than merely trusting
	// a filename or an unchanged Release ID. Without an upstream digest, only an
	// unchanged asset identity may use the previously recorded local checksum.
	expectedSHA := strings.TrimPrefix(asset.Digest, "sha256:")
	if expectedSHA == "" && previous != nil && previous.ID == asset.ID &&
		previous.Release == asset.Release && previous.Name == asset.Name && previous.Size == asset.Size && validCvelistSHA(previous.SHA256) {
		expectedSHA = previous.SHA256
	}
	validCache := false
	if expectedSHA != "" {
		if err := c.progress.run(ctx, "archive_checking", "校验已有全量 ZIP", func(ctx context.Context) error {
			digest, err := cvelistFileSHA(ctx, archivePath, asset.Size)
			validCache = err == nil && strings.EqualFold(digest, expectedSHA)
			if validCache {
				asset.SHA256 = digest
			}
			return ctx.Err()
		}); err != nil {
			return nil, nil, err
		}
	}
	if !validCache {
		err := c.retry(ctx, "下载并替换旧全量 CVE ZIP", func(ctx context.Context) error { return c.download(ctx, archivePath, asset, true) })
		if err != nil {
			var progressErr *githubTreeProgressError
			if ctx.Err() != nil || errors.As(err, &progressErr) {
				return nil, nil, err
			}
			if err := c.retry(ctx, "通过 Release 链接下载全量 CVE ZIP", func(ctx context.Context) error { return c.download(ctx, archivePath, asset, false) }); err != nil {
				return nil, nil, err
			}
		}
	}
	var source *cvelistZIPSource
	if err := c.progress.run(ctx, "archive_indexing", "读取全量 ZIP 索引", func(ctx context.Context) error {
		var err error
		source, err = openCvelistZIP(ctx, archivePath)
		return err
	}); err != nil {
		if source != nil {
			err = errors.Join(err, source.close())
		}
		return nil, nil, err
	}
	return source, asset, nil
}

func (c *cvelistArchiveClient) retry(ctx context.Context, message string, fn func(context.Context) error) error {
	var last error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(time.Second << (attempt - 1))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		if c.limiter != nil {
			if err := c.limiter.Wait(ctx); err != nil {
				return err
			}
		}
		last = c.progress.run(ctx, "github_requesting", fmt.Sprintf("%s，第 %d/3 次尝试", message, attempt+1), fn)
		if last == nil {
			return nil
		}
		var progressErr *githubTreeProgressError
		if ctx.Err() != nil || errors.As(last, &progressErr) {
			return last
		}
	}
	return last
}

func (c *cvelistArchiveClient) authorize(req *http.Request) error {
	if c.access.beforeRequest != nil {
		if err := c.access.beforeRequest(req.Context()); err != nil {
			return err
		}
	}
	if c.access.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.access.token)
	}
	return nil
}

func (c *cvelistArchiveClient) latest(ctx context.Context) (*cvelistArchiveAsset, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	if err := c.authorize(req); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req = req.WithContext(ctx)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "manscan-cvelist-components")
	client := *c.httpClient
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err := errors.Join(readErr, resp.Body.Close()); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub Release 元数据返回 HTTP %d", resp.StatusCode)
	}
	if len(body) > 2<<20 {
		return nil, errors.New("GitHub Release 元数据超过 2 MiB")
	}
	var release struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			ID     int64  `json:"id"`
			Name   string `json:"name"`
			Size   int64  `json:"size"`
			Digest string `json:"digest"`
			URL    string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return nil, err
	}
	var chosen *cvelistArchiveAsset
	for _, item := range release.Assets {
		if !cvelistFullAssetPattern.MatchString(item.Name) {
			continue
		}
		if chosen != nil {
			return nil, errors.New("Release 包含多个全量 ZIP，无法确定唯一快照")
		}
		chosen = &cvelistArchiveAsset{Release: release.Tag, ID: item.ID, Name: item.Name, Size: item.Size, Digest: item.Digest}
		if err := chosen.validate(); err != nil {
			return nil, err
		}
		if item.URL != chosen.downloadURL() {
			return nil, errors.New("全量 ZIP 地址与官方 Release 不匹配")
		}
	}
	if chosen == nil {
		return nil, errors.New("最新 Release 缺少全量 CVE ZIP")
	}
	return chosen, nil
}

func (c *cvelistArchiveClient) download(ctx context.Context, destination string, asset *cvelistArchiveAsset, useAPI bool) (err error) {
	if err := asset.validate(); err != nil {
		return err
	}
	endpoint := asset.downloadURL()
	if useAPI {
		endpoint = fmt.Sprintf("https://api.github.com/repos/CVEProject/cvelistV5/releases/assets/%d", asset.ID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if useAPI {
		if err := c.authorize(req); err != nil {
			return err
		}
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "manscan-cvelist-components")
	client := *c.httpClient
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 || req.URL.Scheme != "https" || req.URL.User != nil || (!allowedGitHubReleaseRedirect(req.URL.Host) && req.URL.Host != "api.github.com") {
			return errors.New("拒绝非官方 GitHub ZIP 下载重定向")
		}
		req.Header.Del("Authorization")
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("全量 ZIP 下载返回 HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != asset.Size {
		return errors.New("全量 ZIP 响应大小与元数据不一致")
	}
	file, err := os.CreateTemp(filepath.Dir(destination), ".cvelist-download-*.zip")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() {
		if e := os.Remove(temporary); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}()
	hash := sha256.New()
	var reader io.Reader = cvelistContextReader{ctx, resp.Body}
	if c.progress != nil {
		reader = githubTreeProgressReader{reader: reader, progress: c.progress}
	}
	n, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(reader, asset.Size+1))
	if copyErr != nil {
		return errors.Join(copyErr, file.Close())
	}
	if n != asset.Size {
		return errors.Join(errors.New("全量 ZIP 下载不完整或超过声明大小"), file.Close())
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if (asset.Digest != "" && asset.Digest != "sha256:"+digest) || (asset.SHA256 != "" && asset.SHA256 != digest) {
		return errors.Join(errors.New("全量 ZIP SHA-256 校验失败"), file.Close())
	}
	if err := file.Sync(); err != nil {
		return errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, destination); err != nil {
		return err
	}
	asset.SHA256 = digest
	return nil
}

type cvelistContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r cvelistContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func cvelistFileSHA(ctx context.Context, name string, expectedSize int64) (digest string, err error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() != expectedSize {
		return "", errors.New("本地 ZIP 类型或大小不一致")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(cvelistContextReader{ctx, file}, expectedSize+1))
	if err != nil {
		return "", err
	}
	if n != expectedSize {
		return "", errors.New("本地 ZIP 读取大小不一致")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

type cvelistZIPSource struct {
	archive    *zip.ReadCloser
	entries    map[string]*zip.File
	nestedPath string
	localPath  string
}

func openCvelistZIP(ctx context.Context, filename string) (*cvelistZIPSource, error) {
	archive, err := zip.OpenReader(filename)
	if err != nil {
		return nil, err
	}
	source := &cvelistZIPSource{archive: archive}
	if err := source.index(ctx); err != nil {
		return nil, errors.Join(err, source.close())
	}
	if len(source.entries) > 0 {
		return source, nil
	}
	// Some official releases wrap the full ZIP inside a .zip.zip asset.
	var inner *zip.File
	for _, file := range archive.File {
		if !file.FileInfo().IsDir() && strings.HasSuffix(file.Name, ".zip") {
			if inner != nil {
				return nil, errors.Join(errors.New("全量包包含多个嵌套 ZIP"), source.close())
			}
			inner = file
		}
	}
	if inner == nil || inner.UncompressedSize64 > uint64(cvelistArchiveMaxBytes) {
		return nil, errors.Join(errors.New("全量 ZIP 不包含 CVE 或内层 ZIP 超过限制"), source.close())
	}
	reader, err := inner.Open()
	if err != nil {
		return nil, errors.Join(err, source.close())
	}
	file, err := os.CreateTemp(filepath.Dir(filename), ".cvelist-inner-*.zip")
	if err != nil {
		return nil, errors.Join(err, reader.Close(), source.close())
	}
	source.nestedPath = file.Name()
	n, copyErr := io.Copy(file, io.LimitReader(cvelistContextReader{ctx, reader}, cvelistArchiveMaxBytes+1))
	closeErr := errors.Join(reader.Close(), file.Close())
	if copyErr != nil || closeErr != nil || n > cvelistArchiveMaxBytes || uint64(n) != inner.UncompressedSize64 {
		return nil, errors.Join(errors.New("内层全量 ZIP 不完整或超过限制"), copyErr, closeErr, source.close())
	}
	if err := archive.Close(); err != nil {
		source.archive = nil
		return nil, errors.Join(err, source.close())
	}
	source.archive, err = zip.OpenReader(source.nestedPath)
	if err != nil {
		return nil, errors.Join(err, source.close())
	}
	if err := source.index(ctx); err != nil {
		return nil, errors.Join(err, source.close())
	}
	if len(source.entries) == 0 {
		return nil, errors.Join(errors.New("内层 ZIP 不包含 CVE JSON，不支持更多嵌套层级"), source.close())
	}
	return source, nil
}

func (s *cvelistZIPSource) index(ctx context.Context) error {
	if len(s.archive.File) > 2_000_000 {
		return errors.New("全量 ZIP 条目数超过限制")
	}
	s.entries = make(map[string]*zip.File)
	for _, file := range s.archive.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if file.FileInfo().IsDir() {
			continue
		}
		name := file.Name
		if path.IsAbs(name) || path.Clean(name) != name || strings.HasPrefix(name, "../") || strings.Contains(name, "\\") {
			return errors.New("ZIP 包含不安全条目路径")
		}
		base := path.Base(name)
		if !strings.HasSuffix(base, ".json") {
			continue
		}
		id := strings.TrimSuffix(base, ".json")
		if !cvelistIDPattern.MatchString(id) {
			continue
		}
		if !file.Mode().IsRegular() {
			return errors.New("ZIP 的 CVE 条目不是普通文件")
		}
		if _, exists := s.entries[id]; exists {
			return errors.New("全量 ZIP 中出现重复 CVE 编号")
		}
		s.entries[id] = file
	}
	return nil
}

func (s *cvelistZIPSource) fetch(ctx context.Context, id string) (*cvelistSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file := s.entries[id]
	if file == nil {
		return nil, errors.New("当前全量 ZIP 未收录该 CVE，保留已有组件")
	}
	if file.UncompressedSize64 > cvelistRecordMaxBytes {
		return nil, errors.New("CVE ZIP 条目解压后超过 16 MiB")
	}
	r, err := file.Open()
	if err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(io.LimitReader(cvelistContextReader{ctx, r}, cvelistRecordMaxBytes+1))
	if err := errors.Join(readErr, r.Close()); err != nil {
		return nil, err
	}
	if len(body) > cvelistRecordMaxBytes {
		return nil, errors.New("CVE ZIP 条目超过大小限制")
	}
	return parseCvelistComponents(id, body)
}

func (s *cvelistZIPSource) close() error {
	var err error
	if s.archive != nil {
		err = s.archive.Close()
		s.archive = nil
	}
	if s.localPath != "" {
		if e := os.Remove(s.localPath); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	if s.nestedPath != "" {
		if e := os.Remove(s.nestedPath); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	return err
}
