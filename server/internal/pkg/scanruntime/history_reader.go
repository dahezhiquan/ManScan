package scanruntime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"sync"
)

// HistoryReader 仅保留历史文件的计数和最近翻页位置，不缓存日志正文。
type HistoryReader struct {
	mu      sync.Mutex
	entries map[string]historyEntry
}

type historyEntry struct {
	info             os.FileInfo
	offset, position int64
	summary          ResultSummary
	valid            bool
}

func (e historyEntry) matches(info os.FileInfo) bool {
	return e.info != nil && os.SameFile(e.info, info) && e.info.Size() == info.Size() && e.info.ModTime().Equal(info.ModTime())
}

func (r *HistoryReader) lookup(path string) historyEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.entries[path]
}

func (r *HistoryReader) store(path string, e historyEntry) {
	const maxEntries = 256
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.entries == nil {
		r.entries = make(map[string]historyEntry)
	}
	if _, ok := r.entries[path]; !ok && len(r.entries) >= maxEntries {
		for key := range r.entries {
			delete(r.entries, key)
			break
		}
	}
	r.entries[path] = e
}

// Summary 对追加、替换或截断后的文件重新计算，目标数始终采用本次请求的值。
func (r *HistoryReader) Summary(path string, targetCount int) (ResultSummary, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return ResultSummary{}, false, err
	}
	entry := r.lookup(path)
	if entry.matches(info) {
		entry.summary.TargetCount = targetCount
		return entry.summary, entry.valid, nil
	}
	summary, ok, err := ReadResultSummaryFromMatchLog(path, targetCount)
	if err != nil {
		return ResultSummary{}, false, err
	}
	entry = historyEntry{info: info, summary: summary, valid: ok}
	if after, statErr := os.Stat(path); statErr == nil && entry.matches(after) {
		r.store(path, entry)
	}
	return summary, ok, nil
}

// Before 从日志尾部或上一页的字节位置倒读。遇到同一结果只采用最新一条，
// 多找到一条有效记录即可确定还有上一页，无需遍历整个文件。
func (r *HistoryReader) Before(ctx context.Context, path string, offset int64, limit int) (TaskLogsPage, error) {
	f, err := os.Open(path)
	if err != nil {
		return TaskLogsPage{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return TaskLogsPage{}, err
	}
	if limit <= 0 {
		limit = DefaultLogPageSize
	}
	end := info.Size()
	if hint := r.lookup(path); offset > 0 && hint.offset == offset && hint.matches(info) {
		end = hint.position
	}
	page := TaskLogsPage{Events: make([]TaskLogEvent, 0, min(limit, MaxLogPageSize))}
	seen := make(map[string]struct{})
	var position int64
	err = readLinesBackward(ctx, f, end, func(start int64, line []byte) bool {
		var event TaskLogEvent
		if json.Unmarshal(line, &event) != nil || (offset > 0 && event.Seq >= offset) || ShouldHideFrontendLogEvent(event) {
			return true
		}
		if key := frontendResultEventKey(event); key != "" {
			if _, ok := seen[key]; ok {
				return true
			}
			seen[key] = struct{}{}
		}
		if len(page.Events) == limit {
			page.HasMore = true
			return false
		}
		page.Events = append(page.Events, event)
		page.NextOffset, position = event.Seq, start
		return true
	})
	if err != nil {
		return TaskLogsPage{}, err
	}
	slices.Reverse(page.Events)
	if page.HasMore {
		r.store(path, historyEntry{info: info, offset: page.NextOffset, position: position})
	}
	return page, nil
}

// 与正向读取保持相同的单行上限，跨块行在下一块补全。
func readLinesBackward(ctx context.Context, f *os.File, end int64, visit func(int64, []byte) bool) error {
	const maxLine = 2 * 1024 * 1024
	block := make([]byte, 64*1024)
	var tail []byte
	for end > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(len(block)), end)
		end -= n
		if _, err := f.ReadAt(block[:n], end); err != nil {
			return err
		}
		data := block[:n]
		for len(data) > 0 {
			cut := bytes.LastIndexByte(data, '\n') + 1
			line := data[cut:]
			if len(line)+len(tail) >= maxLine {
				return bufio.ErrTooLong
			}
			if cut == 0 && end > 0 {
				slices.Reverse(line)
				tail = append(tail, line...)
				break
			}
			if len(tail) > 0 {
				slices.Reverse(tail)
				line = append(line, tail...)
				tail = nil
			}
			if len(line) > 0 && !visit(end+int64(cut), line) {
				return nil
			}
			if cut == 0 {
				break
			}
			data = data[:cut-1]
		}
	}
	return nil
}
