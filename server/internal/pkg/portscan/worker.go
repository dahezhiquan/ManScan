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
	"strings"

	"ManScan/server/internal/model/dto"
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
	var req workerRequest
	decoder := json.NewDecoder(io.LimitReader(input, 32<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return err
	}
	encoder := json.NewEncoder(output)
	report, err := scanner.Scan(ctx, req.Config, req.Targets, req.Exclusions, func(f Finding) error {
		return encoder.Encode(workerEvent{Kind: "finding", Finding: &f})
	}, func(p DiscoveryProgress) error {
		return encoder.Encode(workerEvent{Kind: "discovery", Discovery: &p})
	})
	if err != nil {
		return errors.Join(err, encoder.Encode(workerEvent{Kind: "error", Error: err.Error()}))
	}
	return encoder.Encode(workerEvent{Kind: "done", Report: &report})
}

func (s *workerScanner) Scan(ctx context.Context, c dto.PortScanConfig, targets, exclusions []string, emit func(Finding) error, progress func(DiscoveryProgress) error) (Report, error) {
	data, err := json.Marshal(workerRequest{c, targets, exclusions})
	if err != nil {
		return Report{}, err
	}
	if len(data) > 32<<20 {
		return Report{}, fmt.Errorf("端口扫描工作请求过大")
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.executable, WorkerArgument)
	cmd.Stdin = strings.NewReader(string(data))
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Report{}, err
	}
	// SDK logs are not the wire protocol. Errors are returned explicitly as JSON events.
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return Report{}, err
	}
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
	if err != nil {
		return report, err
	}
	if ctx.Err() != nil {
		return report, ctx.Err()
	}
	if readErr != nil || waitErr != nil {
		return report, errors.Join(readErr, waitErr)
	}
	if !done {
		return report, fmt.Errorf("端口扫描工作进程未报告完成")
	}
	return report, nil
}
