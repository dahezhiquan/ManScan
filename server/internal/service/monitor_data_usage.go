package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"time"

	"ManScan/server/internal/model/dto"
)

func (s *monitorSampler) runUsage(ctx context.Context) {
	ticker := time.NewTicker(monitorSampleInterval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		sampleCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		item := s.collectUsage(sampleCtx)
		cancel()
		s.mu.Lock()
		s.usage = item
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func dataCategory(path string) string {
	first, _, _ := strings.Cut(path, "/")
	switch first {
	case "responses":
		return "responses"
	case "runtime":
		if strings.HasSuffix(path, ".log") || strings.HasSuffix(path, ".jsonl") || strings.HasSuffix(path, ".zip") {
			return "logs"
		}
		return "runtime"
	case "cache", "attack-path-cache":
		return "cache"
	case "tmp":
		return "temporary"
	default:
		return "other"
	}
}

func (s *monitorSampler) collectUsage(ctx context.Context) dto.MonitorMetric {
	entries := []dto.MonitorDataUsage{}
	positions := map[string]int{}
	for _, key := range []string{"logs", "responses", "runtime", "cache", "temporary", "other"} {
		positions[key] = len(entries)
		entries = append(entries, dto.MonitorDataUsage{Key: key, Source: "filesystem", Status: "ok"})
	}
	// Root.FS confines all metadata lookups to the configured data directory, including races with symlinks.
	root, err := os.OpenRoot(s.root)
	partial := false
	if err != nil {
		for i := range entries {
			entries[i].Status = "unavailable"
		}
		partial = true
	} else {
		visited := 0
		walkErr := fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, entryErr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			visited++
			if visited > 1000000 {
				return errors.New("directory entry budget exceeded")
			}
			if entryErr != nil {
				partial = true
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				partial = true
				return nil
			}
			if !info.Mode().IsRegular() || info.Size() < 0 {
				return nil
			}
			index := positions[dataCategory(path)]
			entries[index].Bytes += uint64(info.Size())
			entries[index].Files++
			return nil
		})
		closeErr := root.Close()
		if walkErr != nil || closeErr != nil {
			partial = true
		}
		if partial {
			for i := range entries {
				entries[i].Status = "partial"
			}
		}
	}
	screenshots := dto.MonitorDataUsage{Key: "screenshots", Source: "database", Status: "unavailable"}
	if s.options.Repository != nil {
		size, count, err := s.options.Repository.ScreenshotUsage(ctx)
		if err == nil {
			screenshots.Bytes = size
			screenshots.Files = count
			screenshots.Status = "ok"
		}
	}
	if screenshots.Status != "ok" {
		partial = true
	}
	entries = append(entries, screenshots)
	item := sampledMetric("scan_data_usage", "扫描数据占用", "bytes", entries, time.Now().UTC())
	if partial {
		item.Status = "partial"
		item.Message = "部分占用统计不可用或仅完成部分遍历"
	}
	return item
}
