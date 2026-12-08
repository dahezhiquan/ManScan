package job_handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/service"
)

const cvelistLocalFilename = "cvelist.zip"

func (h *cvelistComponentsHandler) uploadDirectory(jobID int64) string {
	return filepath.Join(h.rootDir, "data", "tmp", "cvelist_components", "uploads", fmt.Sprintf("job-%d", jobID))
}

// UploadArchive 流式接收 ZIP，验证索引后原子替换固定文件；客户端文件名不参与路径拼接。
func (h *cvelistComponentsHandler) UploadArchive(ctx context.Context, jobID int64, reader io.Reader) (result *dto.ScheduledJobArchive, err error) {
	if jobID <= 0 || reader == nil {
		return nil, service.ErrInvalidJobArchive
	}
	dir := h.uploadDirectory(jobID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(dir, ".upload-*.tmp")
	if err != nil {
		return nil, err
	}
	temporary := file.Name()
	defer func() {
		if e := os.Remove(temporary); e != nil && !errors.Is(e, os.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}()
	digest := sha256.New()
	size, copyErr := io.Copy(io.MultiWriter(file, digest), io.LimitReader(cvelistContextReader{ctx, reader}, cvelistArchiveMaxBytes+1))
	if copyErr != nil {
		return nil, errors.Join(service.ErrInvalidJobArchive, copyErr, file.Close())
	}
	if size == 0 || size > cvelistArchiveMaxBytes {
		return nil, errors.Join(service.ErrInvalidJobArchive, file.Close())
	}
	if err := file.Sync(); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	source, err := openCvelistZIP(ctx, temporary)
	if err != nil {
		return nil, errors.Join(service.ErrInvalidJobArchive, err)
	}
	count := len(source.entries)
	if err := source.close(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.Rename(temporary, filepath.Join(dir, cvelistLocalFilename)); err != nil {
		return nil, err
	}
	return &dto.ScheduledJobArchive{FileName: cvelistLocalFilename, Size: size, SHA256: hex.EncodeToString(digest.Sum(nil)), CVECount: count}, nil
}

func (h *cvelistComponentsHandler) prepareLocalArchive(ctx context.Context, jobID int64, reporter service.ProgressReporter) (result cvelistComponentSource, asset *cvelistArchiveAsset, resultErr error) {
	if jobID <= 0 {
		return nil, nil, service.ErrInvalidJobArchive
	}
	name := filepath.Join(h.uploadDirectory(jobID), cvelistLocalFilename)
	info, err := os.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, errors.New("该任务的本地 ZIP 不存在，请先上传")
	}
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > cvelistArchiveMaxBytes {
		return nil, nil, service.ErrInvalidJobArchive
	}
	// Pin the current inode so an upload replacing cvelist.zip cannot change this run's input.
	file, err := os.CreateTemp(h.uploadDirectory(jobID), ".cvelist-local-*.zip")
	if err != nil {
		return nil, nil, err
	}
	snapshot := file.Name()
	if err := errors.Join(file.Close(), os.Remove(snapshot)); err != nil {
		return nil, nil, err
	}
	if err := os.Link(name, snapshot); err != nil {
		return nil, nil, err
	}
	owned := true
	defer func() {
		if owned {
			resultErr = errors.Join(resultErr, os.Remove(snapshot))
		}
	}()
	name = snapshot
	info, err = os.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > cvelistArchiveMaxBytes {
		return nil, nil, service.ErrInvalidJobArchive
	}
	progress := &githubTreeProgress{reporter: reporter, directory: "本地 CVE ZIP"}
	var digest string
	if err := progress.run(ctx, "archive_checking", "校验本地 ZIP", func(ctx context.Context) error {
		var err error
		digest, err = cvelistFileSHA(ctx, name, info.Size())
		return err
	}); err != nil {
		return nil, nil, err
	}
	var source *cvelistZIPSource
	if err := progress.run(ctx, "archive_indexing", "读取本地 ZIP 索引", func(ctx context.Context) error {
		var err error
		source, err = openCvelistZIP(ctx, name)
		return err
	}); err != nil {
		if source != nil {
			err = errors.Join(err, source.close())
		}
		return nil, nil, err
	}
	source.localPath = snapshot
	owned = false
	return source, &cvelistArchiveAsset{Source: "local", Name: cvelistLocalFilename, Size: info.Size(), SHA256: digest}, nil
}

var _ service.JobArchiveUploader = (*cvelistComponentsHandler)(nil)
