package portscan

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/monitoring"
)

// WorkerArgument selects the internal SDK worker entry point of the server binary.
const WorkerArgument = "--manscan-port-scan-worker"

type workerRequest struct {
	Config              dto.PortScanConfig
	Targets, Exclusions []string
}
type workerEvent struct {
	Kind      string             `json:"kind"`
	Finding   *Finding           `json:"finding,omitempty"`
	Report    *Report            `json:"report,omitempty"`
	Discovery *DiscoveryProgress `json:"discovery,omitempty"`
	Progress  *RequestProgress   `json:"progress,omitempty"`
	Error     string             `json:"error,omitempty"`
}
type workerScanner struct{ executable string }

// NewWorkerScanner isolates the Go SDK in the same server executable for reliable cancellation.
func NewWorkerScanner() (Scanner, error) {
	p, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return &workerScanner{executable: p}, nil
}

// RunWorker serves one SDK request. It does not load the HTTP server or database.
func RunWorker(ctx context.Context, input io.Reader, output io.Writer) error {
	return runWorker(ctx, input, output, NewScanner())
}

func runWorker(ctx context.Context, input io.Reader, output io.Writer, scanner Scanner) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	var req workerRequest
	decoder := json.NewDecoder(io.LimitReader(input, 32<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return err
	}
	encoder := json.NewEncoder(output)
	var outputMu sync.Mutex
	encode := func(event workerEvent) error {
		outputMu.Lock()
		defer outputMu.Unlock()
		return encoder.Encode(event)
	}
	ctx = WithRequestProgress(ctx, func(p RequestProgress) error {
		return encode(workerEvent{Kind: "progress", Progress: &p})
	})
	report, err := scanner.Scan(ctx, req.Config, req.Targets, req.Exclusions, func(f Finding) error {
		return encode(workerEvent{Kind: "finding", Finding: &f})
	}, func(p DiscoveryProgress) error {
		return encode(workerEvent{Kind: "discovery", Discovery: &p})
	})
	if err != nil {
		return errors.Join(err, encode(workerEvent{Kind: "error", Error: err.Error()}))
	}
	return encode(workerEvent{Kind: "done", Report: &report})
}

func (s *workerScanner) Scan(parentCtx context.Context, c dto.PortScanConfig, targets, exclusions []string, emit func(Finding) error, progress func(DiscoveryProgress) error) (Report, error) {
	data, err := json.Marshal(workerRequest{c, targets, exclusions})
	if err != nil {
		return Report{}, err
	}
	if len(data) > 32<<20 {
		return Report{}, fmt.Errorf("端口扫描工作请求过大")
	}
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.executable, WorkerArgument)
	// Let the SDK flush the final request counters before the cancellation fallback kills it.
	cmd.Cancel = func() error {
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = strings.NewReader(string(data))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Report{}, err
	}
	// SDK logs are not the wire protocol. Errors are returned explicitly as JSON events.
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return Report{}, errors.Join(err, parentCtx.Err())
	}
	defer monitoring.Track(ctx, cmd.Process.Pid, "port_scan")()
	lines := bufio.NewScanner(stdout)
	lines.Buffer(make([]byte, 4096), 1<<20)
	report := Report{}
	done := false
	for lines.Scan() {
		var event workerEvent
		if decodeErr := json.Unmarshal(lines.Bytes(), &event); decodeErr != nil {
			err = fmt.Errorf("端口扫描工作进程输出无效: %w", decodeErr)
			break
		}
		switch event.Kind {
		case "progress":
			if event.Progress == nil {
				err = fmt.Errorf("端口扫描请求统计为空")
			} else if handler := requestHandler(ctx); handler != nil {
				err = handler(*event.Progress)
			}
		case "discovery":
			if event.Discovery == nil {
				err = fmt.Errorf("主机发现进度为空")
			} else if progress != nil {
				err = progress(*event.Discovery)
			}
		case "finding":
			if event.Finding == nil {
				err = fmt.Errorf("端口扫描结果为空")
			} else {
				err = emit(*event.Finding)
			}
		case "done":
			if event.Report == nil {
				err = fmt.Errorf("端口扫描完成信息为空")
			} else {
				report = *event.Report
				done = true
			}
		case "error":
			err = errors.New(event.Error)
		default:
			err = fmt.Errorf("未知端口扫描事件 %q", event.Kind)
		}
		if err != nil {
			break
		}
	}
	if err != nil {
		cancel()
	}
	readErr := lines.Err()
	if readErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	// Cleanup cancels the worker context after protocol/SDK/callback errors.
	// Only caller cancellation may classify the task as cancelled; otherwise
	// preserve the original failure instead of adding our own context.Canceled.
	if err != nil {
		return report, errors.Join(err, parentCtx.Err())
	}
	if parentCtx.Err() != nil {
		return report, parentCtx.Err()
	}
	if readErr != nil {
		return report, readErr
	}
	if waitErr != nil {
		return report, waitErr
	}
	if !done {
		return report, fmt.Errorf("端口扫描工作进程未报告完成")
	}
	return report, nil
}
