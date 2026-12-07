package portscan

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/runner"
)

// RequestProgress contains cumulative counters for one invocation, across all
// exclusion groups. Stage counters are separate from the eventual task total.
type RequestProgress struct {
	Stage             string `json:"stage"`
	Requests          int64  `json:"requests"`
	TotalRequests     int64  `json:"total_requests"`
	CompletedRequests int64  `json:"completed_requests"`
	StageTotal        int64  `json:"stage_total"`
	StageCompleted    int64  `json:"stage_completed"`
	Finished          bool   `json:"finished"`
}

const requestProgressInterval = 10 * time.Second

type progressContextKey struct{}
type requestProgressHandler func(RequestProgress) error

// WithRequestProgress observes counters without changing the scanner result API.
// The callback is serialized and reports at ten-second intervals, except at
// stage boundaries and completion. Returning an error cancels scanning.
func WithRequestProgress(ctx context.Context, handler func(RequestProgress) error) context.Context {
	return context.WithValue(ctx, progressContextKey{}, requestProgressHandler(handler))
}

func requestHandler(ctx context.Context) requestProgressHandler {
	handler, _ := ctx.Value(progressContextKey{}).(requestProgressHandler)
	return handler
}

type requestTracker struct {
	mu                         sync.Mutex
	p                          RequestProgress
	groupTotal, groupCompleted int64
	emitMu                     sync.Mutex
	handler                    requestProgressHandler
	cancel                     context.CancelFunc
	err                        error
	last                       RequestProgress
	hasLast                    bool
	lastReportedAt             time.Time
	stop                       chan struct{}
	done                       chan struct{}
	reset                      chan struct{}
}

func newRequestTracker(ctx context.Context, cancel context.CancelFunc) *requestTracker {
	t := &requestTracker{handler: requestHandler(ctx), cancel: cancel, stop: make(chan struct{}), done: make(chan struct{}), reset: make(chan struct{}, 1)}
	go func() {
		defer close(t.done)
		ticker := time.NewTicker(requestProgressInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				t.flush(false)
			case <-t.reset:
				// Start the next interval at the last emitted boundary or update.
				ticker.Reset(requestProgressInterval)
			case <-t.stop:
				return
			}
		}
	}()
	return t
}

func (t *requestTracker) begin(stage string, total int64) {
	t.mu.Lock()
	t.p.Stage, t.p.StageTotal, t.p.StageCompleted = stage, total, 0
	t.mu.Unlock()
	t.flush(true)
}

func (t *requestTracker) probe(verification bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.p.Requests++
	t.p.TotalRequests++
	// Verification is only known after open ports are found. Passive retries
	// can likewise exceed the initial one-request-per-host estimate.
	if verification || t.groupCompleted >= t.groupTotal {
		t.groupTotal++
		t.p.StageTotal++
	}
	t.groupCompleted++
	t.p.CompletedRequests++
	t.p.StageCompleted++
}

func (t *requestTracker) run(ctx context.Context, o *runner.Options) error {
	total, err := estimateRequests(o)
	if err != nil {
		return err
	}
	t.mu.Lock()
	t.groupTotal, t.groupCompleted = total, 0
	t.mu.Unlock()
	o.OnProbe = t.probe
	started := time.Now()
	err = runSDK(ctx, o)
	if err == nil && (o.MaxRuntime == 0 || time.Since(started) < o.MaxRuntime) {
		t.mu.Lock()
		// Already-open ports skipped on later retries complete logical work
		// without becoming actual requests.
		remaining := t.groupTotal - t.groupCompleted
		t.p.TotalRequests += remaining
		t.p.CompletedRequests += remaining
		t.p.StageCompleted += remaining
		t.mu.Unlock()
	}
	t.flush(false)
	return err
}

func (t *requestTracker) flush(force bool) {
	t.emitMu.Lock()
	defer t.emitMu.Unlock()
	if t.err != nil || t.handler == nil {
		return
	}
	t.mu.Lock()
	p := t.p
	t.mu.Unlock()
	if p.Stage == "" || (t.hasLast && p == t.last) {
		return
	}
	now := time.Now()
	if !force && t.hasLast && now.Sub(t.lastReportedAt) < requestProgressInterval {
		return
	}
	t.lastReportedAt = now
	t.last, t.hasLast = p, true
	if err := t.handler(p); err != nil {
		t.err = err
		t.cancel()
		return
	}
	select {
	case t.reset <- struct{}{}:
	default:
	}
}

func (t *requestTracker) close(success bool) error {
	close(t.stop)
	<-t.done
	t.mu.Lock()
	t.p.Finished = success
	t.mu.Unlock()
	t.flush(true)
	return t.err
}

func estimateRequests(o *runner.Options) (int64, error) {
	hosts := int64(len(o.Host))
	if o.Passive {
		return hosts, nil
	}
	if o.OnlyHostDiscovery {
		perHost := int64(len(o.TcpSynPingProbes) + len(o.TcpAckPingProbes))
		for _, enabled := range []bool{o.IcmpEchoRequestProbe, o.IcmpTimestampRequestProbe, o.IcmpAddressMaskRequestProbe, o.ArpPing, o.IPv6NeighborDiscoveryPing} {
			if enabled {
				perHost++
			}
		}
		return hosts * perHost, nil
	}
	ports, err := runner.ParsePorts(o)
	if err != nil {
		return 0, err
	}
	return hosts * int64(len(ports)) * int64(o.Retries), nil
}

func estimateGroups(cOptions []runner.Options) (int64, error) {
	var total int64
	for i := range cOptions {
		count, err := estimateRequests(&cOptions[i])
		if err != nil {
			return 0, err
		}
		total += count
	}
	return total, nil
}

func finishTracking(t *requestTracker, err *error) {
	*err = errors.Join(*err, t.close(*err == nil))
}
