package scanruntime

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultLogPageSize = 200
	MaxLogPageSize     = 1000
	MaxSubscribers     = 32

	ScreenshotTargetSucceeded = "asset_domain_screenshot_target_succeeded"
	ScreenshotTargetFailed    = "asset_domain_screenshot_target_failed"
	ScreenshotTargetSkipped   = "asset_domain_screenshot_target_skipped"

	automaticFingerprintCompletedMessage         = "已完成自动指纹识别："
	automaticVulnerabilityTemplatesLoadedMessage = "已加载漏洞模版数量："
)

var ansiLogPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

type TaskProgressSnapshot struct {
	Hosts                   int64     `json:"hosts"`
	AliveHosts              *int64    `json:"alive_hosts,omitempty"`
	UnresponsiveHosts       *int64    `json:"unresponsive_hosts,omitempty"`
	Templates               int64     `json:"templates"`
	TotalRequests           int64     `json:"total_requests,omitempty"`
	PreClusterTotalRequests int64     `json:"pre_cluster_total_requests,omitempty"`
	PortScanTotalRequests   *int64    `json:"port_scan_total_requests"`
	Requests                int64     `json:"requests"`
	Matched                 int64     `json:"matched"`
	Errors                  int64     `json:"errors"`
	Percent                 float64   `json:"percent,omitempty"`
	ProgressStatus          string    `json:"progress_status"`
	ProgressStage           string    `json:"progress_stage,omitempty"`
	LastUpdatedAt           time.Time `json:"last_updated_at"`
	LastMessage             string    `json:"last_message,omitempty"`
	LastEventSeq            int64     `json:"last_event_seq"`
	Finished                bool      `json:"finished"`
	FinishedStatus          string    `json:"finished_status,omitempty"`
}

// MarshalJSON publishes a stage percent independently of the task estimate.
// Explicit nulls clear stale stage values in clients that merge SSE snapshots.
func (p TaskProgressSnapshot) MarshalJSON() ([]byte, error) {
	type progressSnapshotJSON struct {
		Hosts                   int64     `json:"hosts"`
		AliveHosts              *int64    `json:"alive_hosts,omitempty"`
		UnresponsiveHosts       *int64    `json:"unresponsive_hosts,omitempty"`
		Templates               int64     `json:"templates"`
		TotalRequests           any       `json:"total_requests,omitempty"`
		PreClusterTotalRequests any       `json:"pre_cluster_total_requests,omitempty"`
		PortScanTotalRequests   *int64    `json:"port_scan_total_requests"`
		Requests                int64     `json:"requests"`
		Matched                 int64     `json:"matched"`
		Errors                  int64     `json:"errors"`
		Percent                 any       `json:"percent,omitempty"`
		ProgressStatus          string    `json:"progress_status"`
		ProgressStage           string    `json:"progress_stage,omitempty"`
		LastUpdatedAt           time.Time `json:"last_updated_at"`
		LastMessage             string    `json:"last_message,omitempty"`
		LastEventSeq            int64     `json:"last_event_seq"`
		Finished                bool      `json:"finished"`
		FinishedStatus          string    `json:"finished_status,omitempty"`
	}

	known := (p.Finished && p.FinishedStatus != "paused") || p.ProgressStatus == "running" || p.ProgressStatus == "finished" ||
		(p.ProgressStatus == "" && p.TotalRequests > 0)
	var totalRequests any
	var preClusterTotalRequests any
	var percent any
	if !known && (p.ProgressStage == "host_discovery" || p.ProgressStage == "port_scan" || p.ProgressStage == "preflight") {
		totalRequests = (*int64)(nil)
		preClusterTotalRequests = (*int64)(nil)
		percent = (*float64)(nil)
	}
	if known {
		total := p.TotalRequests
		value := p.Percent
		totalRequests = &total
		percent = &value
		if p.PreClusterTotalRequests > 0 {
			preClusterTotal := p.PreClusterTotalRequests
			preClusterTotalRequests = &preClusterTotal
		}
	}

	if p.ProgressStage == "port_scan" && (!p.Finished || p.FinishedStatus == "paused") {
		value := p.Percent
		percent = &value
	}
	var portScanTotalRequests *int64
	if p.ProgressStage == "port_scan" {
		portScanTotalRequests = p.PortScanTotalRequests
	}
	return json.Marshal(progressSnapshotJSON{
		Hosts:                   p.Hosts,
		AliveHosts:              p.AliveHosts,
		UnresponsiveHosts:       p.UnresponsiveHosts,
		Templates:               p.Templates,
		TotalRequests:           totalRequests,
		PreClusterTotalRequests: preClusterTotalRequests,
		PortScanTotalRequests:   portScanTotalRequests,
		Requests:                p.Requests,
		Matched:                 p.Matched,
		Errors:                  p.Errors,
		Percent:                 percent,
		ProgressStatus:          p.ProgressStatus,
		ProgressStage:           p.ProgressStage,
		LastUpdatedAt:           p.LastUpdatedAt,
		LastMessage:             p.LastMessage,
		LastEventSeq:            p.LastEventSeq,
		Finished:                p.Finished,
		FinishedStatus:          p.FinishedStatus,
	})
}

type TaskLogEvent struct {
	Seq        int64     `json:"seq"`
	Time       time.Time `json:"time"`
	Level      string    `json:"level"`
	Type       string    `json:"type"`
	Message    string    `json:"message"`
	Tags       []string  `json:"tags,omitempty"`
	ResultKey  string    `json:"result_key,omitempty"`
	TemplateID string    `json:"template_id,omitempty"`
	Severity   string    `json:"severity,omitempty"`
}

type ResultLogMetadata struct {
	ResultKey  string
	TemplateID string
	Severity   string
}

type TaskLogsPage struct {
	Events     []TaskLogEvent
	NextOffset int64
	HasMore    bool
}

type ResultSummary struct {
	CriticalCount           int
	HighCount               int
	MediumCount             int
	LowCount                int
	InfoCount               int
	TechCount               int
	PluginCount             int
	TargetCount             int
	TotalRequests           int64
	PreClusterTotalRequests int64
	RealRequests            int64
	AliveHosts              *int64
	UnresponsiveHosts       *int64
}

type progressRuntimeSnapshot struct {
	CompletedRequests              int64 `json:"completed_requests,omitempty"`
	ExternalRequestTotal           int64 `json:"external_request_total,omitempty"`
	ExternalPreClusterRequestTotal int64 `json:"external_pre_cluster_request_total,omitempty"`
}

func (p progressRuntimeSnapshot) isZero() bool {
	return p.CompletedRequests == 0 &&
		p.ExternalRequestTotal == 0 &&
		p.ExternalPreClusterRequestTotal == 0
}

func (p progressRuntimeSnapshot) normalize() progressRuntimeSnapshot {
	if p.CompletedRequests < 0 {
		p.CompletedRequests = 0
	}
	if p.ExternalRequestTotal < 0 {
		p.ExternalRequestTotal = 0
	}
	if p.ExternalPreClusterRequestTotal < 0 {
		p.ExternalPreClusterRequestTotal = 0
	}
	if p.ExternalPreClusterRequestTotal < p.ExternalRequestTotal {
		p.ExternalPreClusterRequestTotal = p.ExternalRequestTotal
	}
	return p
}

type progressLogState struct {
	lastLoggedAt  time.Time
	lastPercent10 int64
	lastMatched   int64
	lastErrors    int64
}

type cliStatsPayload struct {
	Templates       string `json:"templates"`
	Hosts           string `json:"hosts"`
	Matched         string `json:"matched"`
	Requests        string `json:"requests"`
	ActualRequests  string `json:"actual_requests"`
	Total           string `json:"total"`
	PreClusterTotal string `json:"pre_cluster_total"`
	TotalKnown      string `json:"total_known"`
	Errors          string `json:"errors"`
	Percent         string `json:"percent"`
}

type scannerErrorLogEntry struct {
	Template  string     `json:"template"`
	Type      string     `json:"type"`
	Input     string     `json:"input"`
	Timestamp *time.Time `json:"timestamp"`
	Address   string     `json:"address"`
	Error     string     `json:"error"`
}

type ResultHandler func(payload map[string]interface{})

// DiagnosticLogger receives scanner errors for the server log.
type DiagnosticLogger interface {
	Error(message string, fields ...interface{})
}

// State 保存单个扫描任务的运行时状态。
type State struct {
	ID               int64
	TaskNo           string
	TaskName         string
	TargetCount      int
	LogFilePath      string
	MatchLogFilePath string
	ErrorLogFilePath string
	ProgressFilePath string
	LogFile          *os.File
	MatchLogFile     *os.File

	mu                             sync.RWMutex
	diagnosticLogger               DiagnosticLogger
	events                         []TaskLogEvent
	nextSeq                        int64
	progress                       TaskProgressSnapshot
	resultSummary                  ResultSummary
	matchedTemplate                map[string]struct{}
	matchedResults                 map[string]struct{}
	lastProgressLog                progressLogState
	lastStats                      TaskProgressSnapshot
	completedRequests              int64
	lastLogicalRequests            int64
	externalRequestTotal           int64
	externalPreClusterRequestTotal int64
	mirroredErrors                 int64
	httpStatsBase                  map[string]int
	subscribers                    map[chan TaskLogEvent]struct{}
}

func NewState(taskID int64, taskNo, taskName string, targetCount int, runtimeDir string) (*State, error) {
	taskDir := filepath.Join(runtimeDir, fmt.Sprintf("%d", taskID))
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		return nil, err
	}

	logFilePath := filepath.Join(taskDir, "events.jsonl")
	events, nextSeq := loadExistingEvents(logFilePath, 5000)
	progress, runtimeProgress := loadProgressState(filepath.Join(taskDir, "progress.json"))
	if progress.ProgressStatus == "" {
		switch {
		case progress.Finished:
			progress.ProgressStatus = "finished"
		case progress.TotalRequests > 0:
			progress.ProgressStatus = "running"
		default:
			progress.ProgressStatus = "calculating"
		}
	}
	if progress.LastMessage == "" && progress.ProgressStatus == "calculating" {
		progress.LastMessage = "扫描进度更新"
	}
	matchedResults := make(map[string]struct{})
	logFile, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	matchLogFilePath := filepath.Join(taskDir, "match.log")
	for key := range loadExistingResultMessages(matchLogFilePath) {
		matchedResults[key] = struct{}{}
	}
	if matchedCount := int64(len(matchedResults)); matchedCount > progress.Matched {
		progress.Matched = matchedCount
	}
	matchLogFile, err := os.OpenFile(matchLogFilePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		_ = logFile.Close()
		return nil, err
	}

	completedRequests := runtimeProgress.CompletedRequests
	if completedRequests <= 0 {
		completedRequests = estimateCompletedRequests(progress)
	}

	return &State{
		ID:               taskID,
		TaskNo:           taskNo,
		TaskName:         taskName,
		TargetCount:      targetCount,
		LogFilePath:      logFilePath,
		MatchLogFilePath: matchLogFilePath,
		ErrorLogFilePath: filepath.Join(taskDir, "error.log"),
		ProgressFilePath: filepath.Join(taskDir, "progress.json"),
		LogFile:          logFile,
		MatchLogFile:     matchLogFile,
		matchedTemplate:  make(map[string]struct{}),
		matchedResults:   matchedResults,
		subscribers:      make(map[chan TaskLogEvent]struct{}),
		events:           events,
		nextSeq:          nextSeq,
		httpStatsBase:    loadHTTPStatsBase(events),
		resultSummary: ResultSummary{
			TargetCount: targetCount,
		},
		progress:                       progress,
		completedRequests:              completedRequests,
		externalRequestTotal:           runtimeProgress.ExternalRequestTotal,
		externalPreClusterRequestTotal: runtimeProgress.ExternalPreClusterRequestTotal,
	}, nil
}

func (s *State) AppendHTTPStats(current map[string]int) {
	if len(current) == 0 {
		return
	}

	s.mu.RLock()
	base := cloneHTTPStatsCounts(s.httpStatsBase)
	s.mu.RUnlock()

	merged := mergeHTTPStatsCounts(base, current)
	s.AppendEvent(TaskLogEvent{
		Time:    time.Now(),
		Level:   "info",
		Type:    "http_stats",
		Message: formatHTTPStatsMessage(merged),
	})
}

func (s *State) Append(level, eventType, message string) {
	s.AppendEvent(TaskLogEvent{
		Time:    time.Now(),
		Level:   level,
		Type:    eventType,
		Message: message,
	})
}

// AppendResult records a match event with normalized template tags.
func (s *State) AppendResult(message string, tags []string, metadata ...ResultLogMetadata) {
	event := TaskLogEvent{
		Time:    time.Now(),
		Level:   "match",
		Type:    "result",
		Message: message,
		Tags:    NormalizeResultTags(tags),
	}
	if len(metadata) > 0 {
		event.ResultKey = strings.TrimSpace(metadata[0].ResultKey)
		event.TemplateID = strings.TrimSpace(metadata[0].TemplateID)
		event.Severity = normalizeResultSeverity(metadata[0].Severity)
	}
	s.AppendEvent(event)
}

// SetDiagnosticLogger connects scanner diagnostics to the server logger.
func (s *State) SetDiagnosticLogger(logger DiagnosticLogger) {
	s.mu.Lock()
	s.diagnosticLogger = logger
	s.mu.Unlock()
}

func (s *State) AppendEvent(event TaskLogEvent) {
	if event.Time.IsZero() {
		event.Time = time.Now()
	}

	s.mu.Lock()
	if event.Seq == 0 {
		s.nextSeq++
		event.Seq = s.nextSeq
	}
	if len(s.events) >= 5000 {
		s.events = append(append([]TaskLogEvent{}, s.events[1:]...), event)
	} else {
		s.events = append(s.events, event)
	}
	s.progress.LastEventSeq = event.Seq
	s.progress.LastUpdatedAt = event.Time
	// Hidden diagnostics must not reach the frontend through progress.last_message.
	if !ShouldHideFrontendLogEvent(event) {
		s.progress.LastMessage = event.Message
	}
	if s.LogFile != nil {
		if encoded, err := json.Marshal(event); err == nil {
			writeLogLine(s.LogFile, encoded)
			if strings.EqualFold(event.Level, "match") && s.MatchLogFile != nil {
				writeLogLine(s.MatchLogFile, encoded)
			}
		}
	}
	s.writeProgressSnapshotLocked()

	for ch := range s.subscribers {
		select {
		case ch <- event:
		default:
		}
	}
	logger := s.diagnosticLogger
	s.mu.Unlock()

	if logger != nil && strings.EqualFold(event.Level, "error") && isScannerDiagnostic(event.Type) {
		// The logger deliberately hides fields named "error"; diagnostics use a dedicated field.
		logger.Error("scan task scanner error", "task_id", s.ID, "event_type", event.Type, "diagnostic", event.Message)
	}

}

func isScannerDiagnostic(eventType string) bool {
	switch eventType {
	case "stdout", "stderr", "scanner_error", "stdout_scan_error", "stderr_scan_error":
		return true
	default:
		return false
	}
}

func (s *State) UpdateProgress(fn func(*TaskProgressSnapshot)) {
	s.mu.Lock()
	fn(&s.progress)
	s.writeProgressSnapshotLocked()
	s.mu.Unlock()
}

func (s *State) SnapshotProgress() TaskProgressSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.progress
}

// SetTemplateCount publishes the current loaded vulnerability template count.
func (s *State) SetTemplateCount(count int64) {
	if s == nil || count < 0 {
		return
	}
	s.UpdateProgress(func(snapshot *TaskProgressSnapshot) {
		snapshot.Templates = count
		snapshot.LastUpdatedAt = time.Now()
	})
}

// SetAssetHostCounts publishes the result of the pre-scan asset liveness probe.
func (s *State) SetAssetHostCounts(aliveCount, unresponsiveCount int) {
	if s == nil {
		return
	}
	if aliveCount < 0 {
		aliveCount = 0
	}
	if unresponsiveCount < 0 {
		unresponsiveCount = 0
	}

	alive := int64(aliveCount)
	unresponsive := int64(unresponsiveCount)
	s.mu.Lock()
	s.progress.AliveHosts = &alive
	s.progress.UnresponsiveHosts = &unresponsive
	s.progress.LastUpdatedAt = time.Now()
	s.resultSummary.AliveHosts = &alive
	s.resultSummary.UnresponsiveHosts = &unresponsive
	s.writeProgressSnapshotLocked()
	s.mu.Unlock()
}

// AddRequestStats merges request counters produced outside the main scanner
// stats stream, such as server-side pre-scan probes.
func (s *State) AddRequestStats(totalDelta, requestDelta, completedDelta int64, message string, preClusterTotalDelta ...int64) {
	s.addRequestStats(totalDelta, requestDelta, completedDelta, message, true, preClusterTotalDelta...)
}

// AddDeferredTotalRequestStats records external request counters without
// exposing their total until the scanner publishes its final executable total.
func (s *State) AddDeferredTotalRequestStats(totalDelta, requestDelta, completedDelta int64, message string, preClusterTotalDelta ...int64) {
	s.addRequestStats(totalDelta, requestDelta, completedDelta, message, false, preClusterTotalDelta...)
}

func (s *State) addRequestStats(totalDelta, requestDelta, completedDelta int64, message string, publishTotal bool, preClusterTotalDelta ...int64) {
	if s == nil {
		return
	}
	if totalDelta < 0 {
		totalDelta = 0
	}
	if requestDelta < 0 {
		requestDelta = 0
	}
	if completedDelta < 0 {
		completedDelta = 0
	}
	preClusterDelta := totalDelta
	if len(preClusterTotalDelta) > 0 {
		preClusterDelta = preClusterTotalDelta[0]
	}
	if preClusterDelta < 0 {
		preClusterDelta = 0
	}
	if totalDelta == 0 && requestDelta == 0 && completedDelta == 0 && preClusterDelta == 0 {
		return
	}
	if strings.TrimSpace(message) == "" {
		message = "扫描进度更新"
	}

	s.UpdateProgress(func(snapshot *TaskProgressSnapshot) {
		s.externalRequestTotal += totalDelta
		s.externalPreClusterRequestTotal += preClusterDelta
		s.completedRequests += completedDelta
		if publishTotal {
			snapshot.TotalRequests += totalDelta
			snapshot.PreClusterTotalRequests += preClusterDelta
		}
		snapshot.Requests += requestDelta
		if publishTotal && snapshot.TotalRequests > 0 {
			snapshot.Percent = NormalizeProgressPercent(
				progressPercentFromCounts(s.completedRequests, snapshot.TotalRequests, snapshot.Percent),
				s.completedRequests,
				snapshot.TotalRequests,
			)
			snapshot.ProgressStatus = "running"
		} else {
			snapshot.ProgressStatus = "calculating"
		}
		snapshot.ProgressStage = "preflight"
		snapshot.PortScanTotalRequests = nil
		snapshot.LastMessage = message
		snapshot.LastUpdatedAt = time.Now()
		snapshot.FinishedStatus = "running"
	})
}

func (s *State) RecordResult(templateID, templateName, severity string, tags []string, keys ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !HasFingerprintTag(tags) && IsInfoSeverity(severity) {
		return false
	}

	key := ""
	if len(keys) > 0 {
		key = strings.TrimSpace(keys[0])
	}
	if key != "" {
		if s.matchedResults == nil {
			s.matchedResults = make(map[string]struct{})
		}
		if _, ok := s.matchedResults[key]; ok {
			return false
		}
		s.matchedResults[key] = struct{}{}
	}

	templateID = strings.TrimSpace(templateID)
	if s.matchedTemplate == nil {
		s.matchedTemplate = make(map[string]struct{})
	}
	if templateID != "" {
		s.matchedTemplate[templateID] = struct{}{}
	}
	if HasFingerprintTag(tags) {
		s.resultSummary.TechCount++
		s.progress.Matched++
		s.writeProgressSnapshotLocked()
		return true
	}

	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		s.resultSummary.CriticalCount++
	case "high":
		s.resultSummary.HighCount++
	case "medium":
		s.resultSummary.MediumCount++
	case "low":
		s.resultSummary.LowCount++
	}
	s.progress.Matched++
	s.writeProgressSnapshotLocked()
	return true
}

// HasFingerprintTag reports whether a template tag list contains a fingerprint tag.
func HasFingerprintTag(tags []string) bool {
	for _, tag := range tags {
		for _, item := range strings.Split(tag, ",") {
			switch strings.ToLower(strings.TrimSpace(item)) {
			case "tech", "detect", "favicon":
				return true
			}
		}
	}
	return false
}

// IsInfoSeverity reports whether a result is informational and should not be
// counted as a vulnerability.
func IsInfoSeverity(severity string) bool {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "info", "informational":
		return true
	default:
		return false
	}
}

func normalizeResultSeverity(severity string) string {
	return strings.ToLower(strings.TrimSpace(severity))
}

func BuildFingerprintResultKey(domain, component string) string {
	return buildStableResultKey("fingerprint", domain, component)
}

func ResultLogMetadataFromJSONPayload(payload map[string]interface{}, tags []string) ResultLogMetadata {
	templateID := FirstNonEmpty(strings.TrimSpace(AsString(payload["template-id"])), "unknown-template")
	severity := ""
	if infoValue, ok := payload["info"].(map[string]interface{}); ok {
		severity = AsString(infoValue["severity"])
	}
	if severity == "" {
		severity = AsString(payload["severity"])
	}
	if severity == "" {
		severity = "unknown"
	}
	return ResultLogMetadata{
		ResultKey:  ResultKeyFromJSONPayload(payload, tags),
		TemplateID: templateID,
		Severity:   severity,
	}
}

func ResultKeyFromJSONPayload(payload map[string]interface{}, tags []string) string {
	kind := "vulnerability"
	if HasFingerprintTag(tags) {
		kind = "fingerprint"
	}
	templateID := FirstNonEmpty(strings.TrimSpace(AsString(payload["template-id"])), "unknown-template")
	input := FirstNonEmpty(
		AsString(payload["input"]),
		AsString(payload["host-input"]),
	)
	matchedAt := FirstNonEmpty(
		AsString(payload["matched-at"]),
		AsString(payload["url"]),
		AsString(payload["host"]),
	)
	matcherName := FirstNonEmpty(
		AsString(payload["matcher-name"]),
		AsString(payload["extractor-name"]),
	)
	return buildStableResultKey(
		kind,
		templateID,
		input,
		matchedAt,
		matcherName,
		resultKeyValue(payload["extracted-results"]),
	)
}

func buildStableResultKey(kind string, parts ...string) string {
	values := make([]string, 0, len(parts)+1)
	values = append(values, normalizeResultKeyPart(kind))
	for _, part := range parts {
		values = append(values, normalizeResultKeyPart(part))
	}
	return strings.Join(values, "\x1f")
}

func normalizeResultKeyPart(value string) string {
	return strings.TrimSpace(strings.ReplaceAll(value, "\x1f", " "))
}

func resultKeyValue(value interface{}) string {
	if value == nil {
		return ""
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}

// NormalizeResultTags trims, lowercases and deduplicates result tags.
func NormalizeResultTags(tags []string) []string {
	result := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		for _, item := range strings.Split(tag, ",") {
			normalized := strings.ToLower(strings.TrimSpace(item))
			if normalized == "" {
				continue
			}
			if _, ok := seen[normalized]; ok {
				continue
			}
			seen[normalized] = struct{}{}
			result = append(result, normalized)
		}
	}
	sort.Strings(result)
	return result
}

func (s *State) SnapshotResultSummary() ResultSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	summary := s.resultSummary
	summary.TargetCount = s.TargetCount
	summary.PluginCount = int(s.progress.Templates)
	summary.TotalRequests = max(s.progress.TotalRequests, s.externalRequestTotal)
	summary.PreClusterTotalRequests = max(s.progress.PreClusterTotalRequests, s.externalPreClusterRequestTotal)
	if summary.PreClusterTotalRequests < summary.TotalRequests {
		summary.PreClusterTotalRequests = summary.TotalRequests
	}
	summary.RealRequests = s.progress.Requests
	summary.AliveHosts = s.progress.AliveHosts
	summary.UnresponsiveHosts = s.progress.UnresponsiveHosts
	return summary
}

func (s *State) SetResultSummary(summary ResultSummary) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.resultSummary = summary
	s.resultSummary.TargetCount = s.TargetCount
	if summary.PluginCount > int(s.progress.Templates) {
		s.progress.Templates = int64(summary.PluginCount)
	}
	if summary.TotalRequests > s.progress.TotalRequests {
		s.progress.TotalRequests = summary.TotalRequests
	}
	if summary.PreClusterTotalRequests > s.progress.PreClusterTotalRequests {
		s.progress.PreClusterTotalRequests = summary.PreClusterTotalRequests
	}
	if summary.RealRequests > s.progress.Requests {
		s.progress.Requests = summary.RealRequests
	}
	if matched := resultSummaryMatchedCount(summary); matched > s.progress.Matched {
		s.progress.Matched = matched
	}
	if completed := estimateCompletedRequests(s.progress); completed > s.completedRequests {
		s.completedRequests = completed
	}
	s.writeProgressSnapshotLocked()
}

func resultSummaryMatchedCount(summary ResultSummary) int64 {
	return int64(summary.CriticalCount + summary.HighCount + summary.MediumCount + summary.LowCount + summary.InfoCount + summary.TechCount)
}

func estimateCompletedRequests(progress TaskProgressSnapshot) int64 {
	if progress.TotalRequests <= 0 {
		return progress.Requests
	}

	completed := int64(math.Round(progress.Percent / 100 * float64(progress.TotalRequests)))
	if completed < progress.Requests {
		completed = progress.Requests
	}
	if completed > progress.TotalRequests {
		return progress.TotalRequests
	}
	return completed
}

func progressPercentFromCounts(requests, total int64, fallback float64) float64 {
	if total <= 0 {
		return fallback
	}
	if requests <= 0 {
		return 0
	}
	return float64(requests) / float64(total) * 100
}

func (s *State) MarkFinished(status string, finishedAt time.Time, message string) {
	logErrors := s.SyncScannerErrors()

	s.mu.Lock()
	s.progress.TotalRequests = max(s.progress.TotalRequests, s.externalRequestTotal)
	s.progress.PreClusterTotalRequests = max(s.progress.PreClusterTotalRequests, s.externalPreClusterRequestTotal)
	s.progress.Finished = true
	s.progress.FinishedStatus = status
	if status != "paused" || s.progress.ProgressStatus != "calculating" {
		s.progress.ProgressStatus = "finished"
	}
	s.progress.LastUpdatedAt = finishedAt
	s.progress.LastMessage = message
	s.progress.Errors = logErrors
	if status == "success" {
		s.progress.Percent = 100
	}
	s.writeProgressSnapshotLocked()

	for ch := range s.subscribers {
		delete(s.subscribers, ch)
		close(ch)
	}
	s.mu.Unlock()
}

func (s *State) SyncScannerErrors() int64 {
	s.mu.RLock()
	syncedCount := s.mirroredErrors
	s.mu.RUnlock()

	events, nextCount := ReadScannerErrorEvents(s.ErrorLogFilePath, syncedCount)
	if nextCount == syncedCount {
		return syncedCount
	}

	s.UpdateProgress(func(snapshot *TaskProgressSnapshot) {
		s.mirroredErrors = nextCount
		snapshot.Errors = nextCount
	})

	for _, event := range events {
		s.AppendEvent(event)
	}

	return nextCount
}

func (s *State) ShouldLogProgress(percent float64, matched, errorsCount int64) bool {
	now := time.Now()
	percent10 := int64(percent) / 10

	s.mu.Lock()
	defer s.mu.Unlock()

	logState := &s.lastProgressLog
	shouldLog := logState.lastLoggedAt.IsZero() ||
		percent10 > logState.lastPercent10 ||
		matched != logState.lastMatched ||
		errorsCount != logState.lastErrors ||
		now.Sub(logState.lastLoggedAt) >= 30*time.Second
	if !shouldLog {
		return false
	}

	logState.lastLoggedAt = now
	logState.lastPercent10 = percent10
	logState.lastMatched = matched
	logState.lastErrors = errorsCount
	return true
}

func (s *State) EventsSince(offset int64, limit int) TaskLogsPage {
	s.mu.RLock()
	defer s.mu.RUnlock()

	filtered := make([]TaskLogEvent, 0, limit)
	for _, event := range s.events {
		if event.Seq <= offset {
			continue
		}
		filtered = append(filtered, event)
		if len(filtered) >= limit {
			break
		}
	}

	hasMore := false
	nextOffset := offset
	if len(filtered) > 0 {
		nextOffset = filtered[len(filtered)-1].Seq
	}
	if len(s.events) > 0 && nextOffset < s.events[len(s.events)-1].Seq {
		hasMore = true
	}

	return TaskLogsPage{
		Events:     filtered,
		NextOffset: nextOffset,
		HasMore:    hasMore,
	}
}

func (s *State) EventsBefore(offset int64, limit int) TaskLogsPage {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.events) == 0 || limit <= 0 {
		return TaskLogsPage{}
	}

	end := len(s.events)
	if offset > 0 {
		end = sort.Search(len(s.events), func(i int) bool {
			return s.events[i].Seq >= offset
		})
	}
	if end <= 0 {
		return TaskLogsPage{}
	}

	start := end - limit
	if start < 0 {
		start = 0
	}

	filtered := append([]TaskLogEvent(nil), s.events[start:end]...)
	nextOffset := int64(0)
	if len(filtered) > 0 {
		nextOffset = filtered[0].Seq
	}

	return TaskLogsPage{
		Events:     filtered,
		NextOffset: nextOffset,
		HasMore:    start > 0,
	}
}

func (s *State) FrontendEventsBefore(offset int64, limit int) TaskLogsPage {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return buildFrontendEventsBefore(s.events, offset, limit)
}

func (s *State) Subscribe() (chan TaskLogEvent, func()) {
	ch := make(chan TaskLogEvent, 64)

	s.mu.Lock()
	if len(s.subscribers) >= MaxSubscribers {
		for existing := range s.subscribers {
			delete(s.subscribers, existing)
			close(existing)
			break
		}
	}
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()

	cancel := func() {
		s.mu.Lock()
		if _, ok := s.subscribers[ch]; ok {
			delete(s.subscribers, ch)
			close(ch)
		}
		s.mu.Unlock()
	}

	return ch, cancel
}

func (s *State) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.LogFile != nil {
		_ = s.LogFile.Close()
		s.LogFile = nil
	}
	if s.MatchLogFile != nil {
		_ = s.MatchLogFile.Close()
		s.MatchLogFile = nil
	}
}

func loadExistingEvents(path string, limit int) ([]TaskLogEvent, int64) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	events := make([]TaskLogEvent, 0, limit)
	var maxSeq int64
	for scanner.Scan() {
		var event TaskLogEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if event.Seq > maxSeq {
			maxSeq = event.Seq
		}
		if limit <= 0 {
			continue
		}
		if len(events) < limit {
			events = append(events, event)
			continue
		}
		copy(events, events[1:])
		events[len(events)-1] = event
	}

	return events, maxSeq
}

func loadHTTPStatsBase(events []TaskLogEvent) map[string]int {
	for index := len(events) - 1; index >= 0; index-- {
		event := events[index]
		if !strings.EqualFold(event.Level, "info") || !strings.EqualFold(event.Type, "http_stats") {
			continue
		}
		if counts := parseHTTPStatsMessage(event.Message); len(counts) > 0 {
			return counts
		}
	}
	return nil
}

func loadProgressSnapshot(path string) TaskProgressSnapshot {
	snapshot, _ := loadProgressState(path)
	return snapshot
}

func loadProgressState(path string) (TaskProgressSnapshot, progressRuntimeSnapshot) {
	snapshot := TaskProgressSnapshot{
		LastUpdatedAt: time.Now(),
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return snapshot, progressRuntimeSnapshot{}
	}
	type progressSnapshotFile TaskProgressSnapshot
	var fileSnapshot struct {
		progressSnapshotFile
		Runtime *progressRuntimeSnapshot `json:"runtime,omitempty"`
	}
	if err := json.Unmarshal(data, &fileSnapshot); err != nil {
		return TaskProgressSnapshot{LastUpdatedAt: time.Now()}, progressRuntimeSnapshot{}
	}
	snapshot = TaskProgressSnapshot(fileSnapshot.progressSnapshotFile)
	if snapshot.LastUpdatedAt.IsZero() {
		snapshot.LastUpdatedAt = time.Now()
	}
	runtimeSnapshot := progressRuntimeSnapshot{}
	if fileSnapshot.Runtime != nil {
		runtimeSnapshot = fileSnapshot.Runtime.normalize()
	}
	return snapshot, runtimeSnapshot
}

func loadExistingResultMessages(path string) map[string]struct{} {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	results := make(map[string]struct{})
	for scanner.Scan() {
		var event TaskLogEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if !strings.EqualFold(event.Level, "match") || !strings.EqualFold(event.Type, "result") {
			continue
		}
		key := strings.TrimSpace(event.ResultKey)
		if key == "" {
			continue
		}
		results[key] = struct{}{}
	}
	return results
}

func ReadResultSummaryFromMatchLog(path string, targetCount int) (ResultSummary, bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return ResultSummary{}, false, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	summary := ResultSummary{TargetCount: targetCount}
	seenResults := make(map[string]struct{})
	for scanner.Scan() {
		var event TaskLogEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if !strings.EqualFold(event.Level, "match") || !strings.EqualFold(event.Type, "result") {
			continue
		}
		key := strings.TrimSpace(event.ResultKey)
		if key == "" {
			continue
		}
		if _, ok := seenResults[key]; ok {
			continue
		}
		seenResults[key] = struct{}{}

		if HasFingerprintTag(event.Tags) {
			summary.TechCount++
			continue
		}
		severity := normalizeResultSeverity(event.Severity)
		if IsInfoSeverity(severity) {
			continue
		}
		switch severity {
		case "critical":
			summary.CriticalCount++
		case "high":
			summary.HighCount++
		case "medium":
			summary.MediumCount++
		case "low":
			summary.LowCount++
		}
	}
	if err := scanner.Err(); err != nil {
		return ResultSummary{}, false, err
	}
	return summary, len(seenResults) > 0, nil
}

func writeLogLine(file *os.File, encoded []byte) {
	if file == nil {
		return
	}
	_, _ = file.Write(append(encoded, '\n'))
}

func (s *State) writeProgressSnapshotLocked() {
	if s.ProgressFilePath == "" {
		return
	}
	type progressSnapshotFile TaskProgressSnapshot
	fileSnapshot := struct {
		progressSnapshotFile
		Runtime *progressRuntimeSnapshot `json:"runtime,omitempty"`
	}{
		progressSnapshotFile: progressSnapshotFile(s.progress),
	}
	runtimeSnapshot := progressRuntimeSnapshot{
		CompletedRequests:              s.completedRequests,
		ExternalRequestTotal:           s.externalRequestTotal,
		ExternalPreClusterRequestTotal: s.externalPreClusterRequestTotal,
	}.normalize()
	if !runtimeSnapshot.isZero() {
		fileSnapshot.Runtime = &runtimeSnapshot
	}
	if encoded, err := json.MarshalIndent(fileSnapshot, "", "  "); err == nil {
		_ = os.WriteFile(s.ProgressFilePath, encoded, 0o644)
	}
}

func StreamCommandOutput(reader io.Reader, state *State, stream string, parseResultJSON bool) {
	StreamCommandOutputWithResultHandler(reader, state, stream, parseResultJSON, nil)
}

func StreamCommandOutputWithResultHandler(reader io.Reader, state *State, stream string, parseResultJSON bool, resultHandler ResultHandler) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	httpStatsCapture := false
	httpStatsLines := make([]string, 0, 8)
	trimHTTPStatsHeader := func(message string) string {
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(message, "[INF]"), "[INFO]"))
	}
	trimHTTPStatsDetail := func(message string) string {
		return strings.TrimPrefix(strings.TrimPrefix(message, "[INF]"), "[INFO]")
	}
	flushHTTPStats := func() {
		if len(httpStatsLines) == 0 {
			httpStatsCapture = false
			return
		}
		snapshot := parseHTTPStatsBlock(httpStatsLines)
		state.AppendHTTPStats(snapshot)
		httpStatsLines = httpStatsLines[:0]
		httpStatsCapture = false
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			if httpStatsCapture {
				flushHTTPStats()
			}
			continue
		}

		if parseResultJSON {
			if HandleJSONResultLineWithResultHandler(line, state, resultHandler) {
				continue
			}
		} else {
			if HandleStatsJSONLine(line, state) {
				state.SyncScannerErrors()
				continue
			}
		}
		if exclusionMessage, ok := ParseExcludedTargetLogLine(line); ok {
			state.Append("info", "target_excluded", exclusionMessage)
			continue
		}

		if level, message, ok := ClassifyScannerLogLine(line); ok {
			if httpStatsCapture {
				if strings.HasPrefix(message, "[INF]   ") || strings.HasPrefix(message, "[INFO]   ") {
					httpStatsLines = append(httpStatsLines, trimHTTPStatsDetail(message))
					continue
				}
				flushHTTPStats()
			}
			if strings.EqualFold(level, "info") && (message == "[INF] Top Status Codes:" || message == "[INFO] Top Status Codes:") {
				httpStatsCapture = true
				httpStatsLines = append(httpStatsLines, trimHTTPStatsHeader(message))
				continue
			}
			if strings.EqualFold(level, "info") {
				if infoMessage := trimAutomaticMappingMessage(message); infoMessage != "" {
					state.Append("info", stream, infoMessage)
				}
			}
			if level == "warn" || level == "error" {
				state.Append(level, stream, message)
			}
		} else if stream == "stderr" {
			// Compiler errors, flag parsing failures and panic stacks have no scanner prefix.
			state.Append("error", stream, strings.TrimSpace(ansiLogPattern.ReplaceAllString(line, "")))
		}

		if !parseResultJSON {
			state.SyncScannerErrors()
		}
	}

	if httpStatsCapture {
		flushHTTPStats()
	}
	if !parseResultJSON {
		state.SyncScannerErrors()
	}

	if err := scanner.Err(); err != nil {
		state.Append("error", stream+"_scan_error", "读取扫描输出失败")
	}
}

func trimAutomaticFingerprintMessage(message string) string {
	return trimAutomaticMappingMessage(message)
}

func trimAutomaticMappingMessage(message string) string {
	message = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(message, "[INF]"), "[INFO]"))
	for _, marker := range []string{
		automaticFingerprintCompletedMessage,
		automaticVulnerabilityTemplatesLoadedMessage,
	} {
		markerIndex := strings.Index(message, marker)
		if markerIndex > 0 && strings.TrimSpace(message[:markerIndex]) != "" {
			return message
		}
	}
	return ""
}

func HandleJSONResultLine(line string, state *State) bool {
	return HandleJSONResultLineWithResultHandler(line, state, nil)
}

func HandleJSONResultLineWithResultHandler(line string, state *State, resultHandler ResultHandler) bool {
	if !strings.HasPrefix(line, "{") {
		return false
	}

	var payload map[string]interface{}
	if err := json.Unmarshal([]byte(line), &payload); err != nil {
		return false
	}
	if payload["_manscan_event"] == "fingerprint_target_completed" {
		if resultHandler != nil {
			resultHandler(payload)
		}
		return true
	}

	if IsMatcherStatusFailurePayload(payload) {
		state.Append("info", "match_failure", FormatJSONMatcherFailureMessage(payload))
		return true
	}

	templateID := AsString(payload["template-id"])
	templateName := ""
	severityText := ""
	tags := []string{}
	if infoValue, ok := payload["info"].(map[string]interface{}); ok {
		templateName = AsString(infoValue["name"])
		severityText = AsString(infoValue["severity"])
		tags = ResultTagsFromInfo(infoValue)
	}
	message := FormatJSONResultMessage(payload)
	metadata := ResultLogMetadataFromJSONPayload(payload, tags)
	if !state.RecordResult(FirstNonEmpty(templateID, "unknown-template"), templateName, severityText, tags, metadata.ResultKey) {
		return true
	}
	state.AppendResult(message, tags, metadata)
	if resultHandler != nil {
		resultHandler(payload)
	}
	return true
}

// IsMatcherStatusFailurePayload reports whether a nuclei JSONL event is only a matcher failure status.
func IsMatcherStatusFailurePayload(payload map[string]interface{}) bool {
	rawStatus, ok := payload["matcher-status"]
	if !ok {
		return false
	}

	switch status := rawStatus.(type) {
	case bool:
		return !status
	case string:
		normalized := strings.ToLower(strings.TrimSpace(status))
		return normalized == "false" || normalized == "0" || normalized == "failed"
	case float64:
		return status == 0
	case int:
		return status == 0
	default:
		return false
	}
}

func FormatJSONMatcherFailureMessage(payload map[string]interface{}) string {
	templateID := strings.TrimSpace(AsString(payload["template-id"]))
	templateName := templateID
	severityText := strings.TrimSpace(AsString(payload["severity"]))
	if infoValue, ok := payload["info"].(map[string]interface{}); ok {
		if name := strings.TrimSpace(AsString(infoValue["name"])); name != "" {
			templateName = name
		}
		if severity := strings.TrimSpace(AsString(infoValue["severity"])); severity != "" {
			severityText = severity
		}
	}
	if templateName == "" {
		templateName = "unknown-template"
	}
	if severityText == "" {
		severityText = "unknown"
	}

	labels := []string{templateName, severityText}
	if matcherName := strings.TrimSpace(AsString(payload["matcher-name"])); matcherName != "" {
		labels = append(labels, matcherName)
	} else if extractorName := strings.TrimSpace(AsString(payload["extractor-name"])); extractorName != "" {
		labels = append(labels, extractorName)
	}

	host := FirstNonEmpty(
		AsString(payload["matched-at"]),
		AsString(payload["host"]),
		AsString(payload["url"]),
	)
	if host == "" {
		host = "unknown-target"
	}

	return fmt.Sprintf("[%s] 匹配失败 %s", strings.Join(labels, "]["), host)
}

func FormatJSONResultMessage(payload map[string]interface{}) string {
	templateID := strings.TrimSpace(AsString(payload["template-id"]))
	templateName := templateID
	severityText := strings.TrimSpace(AsString(payload["severity"]))
	if infoValue, ok := payload["info"].(map[string]interface{}); ok {
		if name := strings.TrimSpace(AsString(infoValue["name"])); name != "" {
			templateName = name
		}
		if severity := strings.TrimSpace(AsString(infoValue["severity"])); severity != "" {
			severityText = severity
		}
	}
	if templateName == "" {
		templateName = "unknown-template"
	}
	if severityText == "" {
		severityText = "unknown"
	}

	labels := []string{templateName, severityText}
	if matcherName := strings.TrimSpace(AsString(payload["matcher-name"])); matcherName != "" {
		labels = append(labels, matcherName)
	} else if extractorName := strings.TrimSpace(AsString(payload["extractor-name"])); extractorName != "" {
		labels = append(labels, extractorName)
	}

	host := FirstNonEmpty(
		AsString(payload["matched-at"]),
		AsString(payload["host"]),
		AsString(payload["url"]),
	)
	if host == "" {
		host = "unknown-target"
	}

	message := fmt.Sprintf("[%s] 命中 %s", strings.Join(labels, "]["), host)
	if extractedResults := formatExtractedResultsLine(payload["extracted-results"]); extractedResults != "" {
		message += "\n" + extractedResults
	}
	return message
}

func formatExtractedResultsLine(value interface{}) string {
	var results []string

	switch typed := value.(type) {
	case []interface{}:
		results = make([]string, 0, len(typed))
		for _, item := range typed {
			if normalized := strings.TrimSpace(AsString(item)); normalized != "" {
				results = append(results, normalized)
			}
		}
	case []string:
		results = make([]string, 0, len(typed))
		for _, item := range typed {
			if normalized := strings.TrimSpace(item); normalized != "" {
				results = append(results, normalized)
			}
		}
	default:
		if normalized := strings.TrimSpace(AsString(value)); normalized != "" {
			results = append(results, normalized)
		}
	}

	if len(results) == 0 {
		return ""
	}
	return fmt.Sprintf("extracted-results：%s", strings.Join(results, ", "))
}

// ResultTagsFromInfo extracts normalized tags from a nuclei result info object.
func ResultTagsFromInfo(info map[string]interface{}) []string {
	if len(info) == 0 {
		return nil
	}
	return NormalizeResultTags(resultStringSlice(info["tags"]))
}

func resultStringSlice(value interface{}) []string {
	switch typed := value.(type) {
	case []interface{}:
		result := make([]string, 0, len(typed))
		for _, item := range typed {
			result = append(result, AsString(item))
		}
		return result
	case []string:
		return typed
	default:
		text := AsString(value)
		if text == "" {
			return nil
		}
		return []string{text}
	}
}

func HandleStatsJSONLine(line string, state *State) bool {
	if !strings.HasPrefix(line, "{") {
		return false
	}

	var payload cliStatsPayload
	if err := json.Unmarshal([]byte(line), &payload); err != nil {
		return false
	}
	if payload.Requests == "" && payload.ActualRequests == "" && payload.Total == "" && payload.Matched == "" && payload.Errors == "" {
		return false
	}

	requests := ParseInt64(payload.Requests)
	actualRequests := ParseInt64(payload.ActualRequests)
	if actualRequests == 0 && payload.ActualRequests == "" {
		actualRequests = requests
	}
	total := ParseInt64(payload.Total)
	preClusterTotal := ParseInt64(payload.PreClusterTotal)
	if payload.PreClusterTotal == "" {
		preClusterTotal = total
	}
	totalKnown := parseStatsBool(payload.TotalKnown)
	if payload.TotalKnown == "" {
		totalKnown = payload.Total != ""
	}
	errorsCount := state.SyncScannerErrors()
	hosts := ParseInt64(payload.Hosts)
	templates := ParseInt64(payload.Templates)
	percent := ParseFloat64(payload.Percent)
	matched := int64(0)
	progressMessage := "扫描进度更新"
	if !totalKnown {
		progressMessage = "扫描进度更新"
	}
	statusChanged := false

	state.UpdateProgress(func(snapshot *TaskProgressSnapshot) {
		snapshot.ProgressStage = "main_scan"
		snapshot.PortScanTotalRequests = nil
		previousStatus := snapshot.ProgressStatus
		logicalDelta := requests - state.lastLogicalRequests
		if logicalDelta < 0 {
			logicalDelta = requests
		}
		state.completedRequests += logicalDelta

		requestDelta := actualRequests - state.lastStats.Requests
		if requestDelta < 0 {
			requestDelta = actualRequests
		}
		snapshot.Requests += requestDelta
		if totalKnown {
			totalWithExternal := state.externalRequestTotal + total
			if totalWithExternal > snapshot.TotalRequests {
				snapshot.TotalRequests = totalWithExternal
			}
			preClusterWithExternal := state.externalPreClusterRequestTotal + preClusterTotal
			if preClusterWithExternal < totalWithExternal {
				preClusterWithExternal = totalWithExternal
			}
			if preClusterWithExternal > snapshot.PreClusterTotalRequests {
				snapshot.PreClusterTotalRequests = preClusterWithExternal
			}
			snapshot.ProgressStatus = "running"
			snapshot.LastMessage = "扫描进度更新"
		} else {
			snapshot.ProgressStatus = "calculating"
			snapshot.LastMessage = "扫描进度更新"
		}
		if hosts > snapshot.Hosts {
			snapshot.Hosts = hosts
		}
		if templates > 0 {
			snapshot.Templates = templates
		}
		snapshot.Errors = errorsCount
		if totalKnown {
			snapshot.Percent = NormalizeProgressPercent(
				progressPercentFromCounts(state.completedRequests, snapshot.TotalRequests, percent),
				state.completedRequests,
				snapshot.TotalRequests,
			)
		} else {
			snapshot.Percent = 0
		}
		percent = snapshot.Percent
		snapshot.LastUpdatedAt = time.Now()
		snapshot.FinishedStatus = "running"
		state.lastLogicalRequests = requests
		state.lastStats.Requests = actualRequests
		state.lastStats.TotalRequests = total
		state.lastStats.Errors = errorsCount
		state.lastStats.Hosts = hosts
		state.lastStats.Templates = templates
		state.lastStats.Percent = snapshot.Percent
		matched = snapshot.Matched
		statusChanged = previousStatus != snapshot.ProgressStatus
	})

	if statusChanged || state.ShouldLogProgress(percent, matched, errorsCount) {
		state.Append("info", "progress", progressMessage)
	}
	return true
}

func FilterFrontendLogEvents(events []TaskLogEvent) []TaskLogEvent {
	if len(events) == 0 {
		return nil
	}

	filtered := make([]TaskLogEvent, 0, len(events))
	seenResults := make(map[string]struct{})
	indexedResults := make(map[string]int)
	matched := 0
	for _, event := range events {
		if ShouldHideFrontendLogEvent(event) {
			continue
		}
		filtered, matched = appendLatestFrontendEvent(filtered, seenResults, indexedResults, matched, len(events), event)
	}
	return filtered
}

func buildFrontendEventsBefore(events []TaskLogEvent, offset int64, limit int) TaskLogsPage {
	if len(events) == 0 || limit <= 0 {
		return TaskLogsPage{}
	}

	filtered := make([]TaskLogEvent, 0, limit)
	matched := 0
	seenResults := make(map[string]struct{})
	indexedResults := make(map[string]int)
	for _, event := range events {
		if offset > 0 && event.Seq >= offset {
			break
		}
		if ShouldHideFrontendLogEvent(event) {
			continue
		}

		filtered, matched = appendLatestFrontendEvent(filtered, seenResults, indexedResults, matched, limit, event)
	}

	nextOffset := int64(0)
	if len(filtered) > 0 {
		nextOffset = filtered[0].Seq
	}

	return TaskLogsPage{
		Events:     filtered,
		NextOffset: nextOffset,
		HasMore:    matched > len(filtered),
	}
}

func frontendResultEventKey(event TaskLogEvent) string {
	if !strings.EqualFold(event.Level, "match") || !strings.EqualFold(event.Type, "result") {
		if strings.EqualFold(event.Level, "info") && strings.EqualFold(event.Type, "http_stats") {
			return "http_stats"
		}
		return ""
	}
	return strings.TrimSpace(event.ResultKey)
}

func appendLatestFrontendEvent(events []TaskLogEvent, seenResults map[string]struct{}, indexedResults map[string]int, matched, limit int, event TaskLogEvent) ([]TaskLogEvent, int) {
	key := frontendResultEventKey(event)
	if key != "" {
		if _, ok := seenResults[key]; !ok {
			seenResults[key] = struct{}{}
			matched++
		}
		if index, ok := indexedResults[key]; ok {
			events = removeIndexedFrontendEvent(events, indexedResults, index)
		}
	} else {
		matched++
	}

	events = append(events, event)
	if key != "" {
		indexedResults[key] = len(events) - 1
	}
	if len(events) > limit {
		events = removeIndexedFrontendEvent(events, indexedResults, 0)
	}
	return events, matched
}

func removeIndexedFrontendEvent(events []TaskLogEvent, indexedResults map[string]int, index int) []TaskLogEvent {
	if index < 0 || index >= len(events) {
		return events
	}

	if key := frontendResultEventKey(events[index]); key != "" {
		delete(indexedResults, key)
	}
	events = append(events[:index], events[index+1:]...)
	for key, itemIndex := range indexedResults {
		if itemIndex > index {
			indexedResults[key] = itemIndex - 1
		}
	}
	return events
}

func ShouldHideFrontendLogEvent(event TaskLogEvent) bool {
	level := strings.TrimSpace(event.Level)
	// These errors are user-facing outcomes with sanitized reasons, not raw diagnostics.
	if strings.EqualFold(level, "error") && event.Type == ScreenshotTargetFailed {
		return false
	}
	if strings.EqualFold(level, "warn") || strings.EqualFold(level, "error") {
		return true
	}
	return false
}

func ClassifyScannerLogLine(line string) (string, string, bool) {
	message := strings.TrimSpace(ansiLogPattern.ReplaceAllString(line, ""))
	if message == "" {
		return "", "", false
	}

	upper := strings.ToUpper(message)
	switch {
	case strings.HasPrefix(upper, "[WRN]"), strings.HasPrefix(upper, "[WARN]"):
		return "warn", message, true
	case strings.HasPrefix(upper, "[ERR]"), strings.HasPrefix(upper, "[ERROR]"), strings.HasPrefix(upper, "[FTL]"), strings.HasPrefix(upper, "[FATAL]"):
		return "error", message, true
	case strings.HasPrefix(upper, "[VER]"):
		return "verbose", message, true
	case strings.HasPrefix(upper, "[INF]"), strings.HasPrefix(upper, "[INFO]"):
		return "info", message, true
	default:
		return "", "", false
	}
}

// ParseExcludedTargetLogLine identifies a scan target skipped by an exclusion rule.
func ParseExcludedTargetLogLine(line string) (string, bool) {
	level, message, ok := ClassifyScannerLogLine(line)
	if !ok || level != "info" {
		return "", false
	}
	message = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(message, "[INF]"), "[INFO]"))
	if !strings.HasPrefix(message, "[禁扫跳过] 目标 ") {
		return "", false
	}
	return message, true
}

func ReadScannerErrorEvents(path string, skip int64) ([]TaskLogEvent, int64) {
	if strings.TrimSpace(path) == "" {
		return nil, skip
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, skip
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	events := make([]TaskLogEvent, 0)
	for seen := int64(0); scanner.Scan(); {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		seen++
		if seen <= skip {
			continue
		}

		event, ok := BuildScannerErrorEvent(line)
		if !ok {
			break
		}
		events = append(events, event)
	}

	if err := scanner.Err(); err != nil {
		return events, skip + int64(len(events))
	}

	return events, skip + int64(len(events))
}

func BuildScannerErrorEvent(line string) (TaskLogEvent, bool) {
	var entry scannerErrorLogEntry
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		return TaskLogEvent{}, false
	}

	eventTime := time.Now()
	if entry.Timestamp != nil && !entry.Timestamp.IsZero() {
		eventTime = *entry.Timestamp
	}

	return TaskLogEvent{
		Time:    eventTime,
		Level:   "error",
		Type:    "scanner_error",
		Message: FormatScannerErrorMessage(entry),
	}, true
}

func FormatScannerErrorMessage(entry scannerErrorLogEntry) string {
	labels := make([]string, 0, 2)
	if template := NormalizeScannerErrorTemplate(entry.Template); template != "" {
		labels = append(labels, template)
	}
	if requestType := strings.TrimSpace(entry.Type); requestType != "" {
		labels = append(labels, requestType)
	}

	label := ""
	if len(labels) > 0 {
		label = "[" + strings.Join(labels, "][") + "] "
	}

	target := FirstNonEmpty(entry.Input, entry.Address)
	errorMessage := strings.TrimSpace(entry.Error)

	switch {
	case target != "" && errorMessage != "":
		return fmt.Sprintf("%s%s: %s", label, target, errorMessage)
	case target != "":
		return label + target
	case errorMessage != "":
		return label + errorMessage
	default:
		return strings.TrimSpace(entry.Template)
	}
}

func NormalizeScannerErrorTemplate(template string) string {
	template = strings.TrimSpace(template)
	if template == "" {
		return ""
	}

	base := filepath.Base(template)
	ext := filepath.Ext(base)
	if strings.EqualFold(ext, ".yaml") {
		base = strings.TrimSuffix(base, ext)
	}
	return base
}

func ReadLogEventsFromFile(path string, offset int64, limit int) ([]TaskLogEvent, bool, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, offset, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	events := make([]TaskLogEvent, 0, limit)
	hasMore := false
	nextOffset := offset

	for scanner.Scan() {
		var event TaskLogEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if event.Seq <= offset {
			continue
		}
		if len(events) < limit {
			events = append(events, event)
			nextOffset = event.Seq
			continue
		}
		hasMore = true
		break
	}
	if err := scanner.Err(); err != nil {
		return nil, false, offset, err
	}

	return events, hasMore, nextOffset, nil
}

func ReadLogEventsBeforeFromFile(path string, offset int64, limit int) ([]TaskLogEvent, bool, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, 0, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	events := make([]TaskLogEvent, 0, limit)
	matched := 0

	for scanner.Scan() {
		var event TaskLogEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if offset > 0 && event.Seq >= offset {
			break
		}

		matched++
		if len(events) < limit {
			events = append(events, event)
			continue
		}

		copy(events, events[1:])
		events[len(events)-1] = event
	}
	if err := scanner.Err(); err != nil {
		return nil, false, 0, err
	}

	nextOffset := int64(0)
	if len(events) > 0 {
		nextOffset = events[0].Seq
	}

	return events, matched > len(events), nextOffset, nil
}

func ReadFrontendLogEventsBeforeFromFile(path string, offset int64, limit int) ([]TaskLogEvent, bool, int64, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, false, 0, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	events := make([]TaskLogEvent, 0, limit)
	matched := 0
	seenResults := make(map[string]struct{})
	indexedResults := make(map[string]int)

	for scanner.Scan() {
		var event TaskLogEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			continue
		}
		if offset > 0 && event.Seq >= offset {
			break
		}
		if ShouldHideFrontendLogEvent(event) {
			continue
		}

		events, matched = appendLatestFrontendEvent(events, seenResults, indexedResults, matched, limit, event)
	}
	if err := scanner.Err(); err != nil {
		return nil, false, 0, err
	}

	nextOffset := int64(0)
	if len(events) > 0 {
		nextOffset = events[0].Seq
	}

	return events, matched > len(events), nextOffset, nil
}

func ParseInt64(value string) int64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}

	var parsed int64
	_, _ = fmt.Sscan(value, &parsed)
	return parsed
}

func ParseFloat64(value string) float64 {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0
	}

	var parsed float64
	_, _ = fmt.Sscan(value, &parsed)
	return parsed
}

func parseStatsBool(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func parseHTTPStatsBlock(lines []string) map[string]int {
	if len(lines) == 0 {
		return nil
	}

	counts := make(map[string]int)
	for _, line := range lines {
		code, value, ok := parseHTTPStatsLine(line)
		if !ok {
			continue
		}
		counts[code] += value
	}
	if len(counts) == 0 {
		return nil
	}
	return counts
}

func parseHTTPStatsMessage(message string) map[string]int {
	message = strings.TrimSpace(message)
	if message == "" {
		return nil
	}
	return parseHTTPStatsBlock(strings.Split(message, "\n"))
}

func parseHTTPStatsLine(line string) (string, int, bool) {
	line = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(line, "[INF]"), "[INFO]"))
	if line == "" || strings.EqualFold(line, "Top Status Codes:") {
		return "", 0, false
	}

	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return "", 0, false
	}

	code := strings.TrimSpace(parts[0])
	if code == "" {
		return "", 0, false
	}

	value := strings.TrimSpace(parts[1])
	if value == "" {
		return "", 0, false
	}

	var parsed int
	if _, err := fmt.Sscan(value, &parsed); err != nil {
		return "", 0, false
	}
	return code, parsed, true
}

func mergeHTTPStatsCounts(base, current map[string]int) map[string]int {
	if len(base) == 0 && len(current) == 0 {
		return nil
	}

	merged := make(map[string]int, len(base)+len(current))
	for code, value := range base {
		merged[code] = value
	}
	for code, value := range current {
		merged[code] += value
	}
	return merged
}

func cloneHTTPStatsCounts(source map[string]int) map[string]int {
	if len(source) == 0 {
		return nil
	}

	cloned := make(map[string]int, len(source))
	for code, value := range source {
		cloned[code] = value
	}
	return cloned
}

func formatHTTPStatsMessage(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}

	type httpStatItem struct {
		Key   string
		Value int
	}

	items := make([]httpStatItem, 0, len(counts))
	for code, value := range counts {
		items = append(items, httpStatItem{Key: code, Value: value})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Value == items[j].Value {
			return items[i].Key < items[j].Key
		}
		return items[i].Value > items[j].Value
	})

	var builder strings.Builder
	builder.WriteString("Top Status Codes:")
	for _, item := range items {
		builder.WriteString("\n  ")
		builder.WriteString(item.Key)
		builder.WriteString(": ")
		builder.WriteString(fmt.Sprintf("%d", item.Value))
	}
	return builder.String()
}

func NormalizeProgressPercent(percent float64, requests, total int64) float64 {
	if total <= 0 {
		return 0
	}
	if requests >= total {
		return 100
	}
	return ClampProgressPercent(percent)
}

func ClampProgressPercent(percent float64) float64 {
	if percent < 0 {
		return 0
	}
	return math.Min(percent, 100)
}

func AsString(value interface{}) string {
	switch typed := value.(type) {
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	case error:
		return typed.Error()
	default:
		if typed == nil {
			return ""
		}
		return fmt.Sprint(typed)
	}
}

func FirstNonEmpty(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			return value
		}
	}
	return ""
}
