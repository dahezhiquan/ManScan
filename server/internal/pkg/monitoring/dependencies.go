package monitoring

import (
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Dependency contains only aggregate HTTP transport statistics, never URLs or credentials.
type Dependency struct {
	Name              string     `json:"name"`
	Status            string     `json:"status"`
	Requests          uint64     `json:"requests"`
	Failures          uint64     `json:"failures"`
	InFlight          uint64     `json:"in_flight"`
	FailurePercent    float64    `json:"failure_percent"`
	AverageDurationMS float64    `json:"average_duration_ms"`
	LastDurationMS    *float64   `json:"last_duration_ms"`
	LastHTTPStatus    *int       `json:"last_http_status"`
	LastCompletedAt   *time.Time `json:"last_completed_at"`
	LastSuccessAt     *time.Time `json:"last_success_at"`
	totalDuration     time.Duration
}

// Dependencies aggregates fixed-label calls since server startup.
type Dependencies struct {
	mu    sync.Mutex
	items map[string]*Dependency
}

// NewDependencies creates a bounded set of known external integrations.
func NewDependencies() *Dependencies {
	d := &Dependencies{items: make(map[string]*Dependency)}
	for _, name := range []string{"soc", "feishu", "vulnerability_alert", "ai_force"} {
		d.items[name] = &Dependency{Name: name, Status: "unobserved"}
	}
	return d
}

// Snapshot returns detached aggregate records.
func (d *Dependencies) Snapshot() []Dependency {
	if d == nil {
		return []Dependency{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Dependency, 0, len(d.items))
	for _, item := range d.items {
		out = append(out, *item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ObserveTransport preserves the existing transport and observes only configured labels.
func ObserveTransport(registries []*Dependencies, name string, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if len(registries) == 0 || registries[0] == nil {
		return base
	}
	d := registries[0]
	d.mu.Lock()
	_, known := d.items[name]
	d.mu.Unlock()
	if !known {
		return base
	}
	return &observedTransport{base: base, registry: d, name: name}
}

type observedTransport struct {
	base     http.RoundTripper
	registry *Dependencies
	name     string
}

func (t *observedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	started := time.Now()
	t.registry.mu.Lock()
	t.registry.items[t.name].InFlight++
	t.registry.mu.Unlock()
	var once sync.Once
	finish := func(status int, failed bool) {
		once.Do(func() {
			now := time.Now()
			elapsed := now.Sub(started)
			ms := float64(elapsed) / float64(time.Millisecond)
			t.registry.mu.Lock()
			defer t.registry.mu.Unlock()
			item := t.registry.items[t.name]
			item.InFlight--
			item.Requests++
			item.totalDuration += elapsed
			if failed {
				item.Failures++
				item.Status = "failed"
			} else {
				item.Status = "ok"
				item.LastSuccessAt = &now
			}
			item.FailurePercent = float64(item.Failures) / float64(item.Requests) * 100
			item.AverageDurationMS = float64(item.totalDuration) / float64(time.Millisecond) / float64(item.Requests)
			item.LastDurationMS = &ms
			item.LastHTTPStatus = &status
			item.LastCompletedAt = &now
		})
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		finish(0, true)
		return resp, err
	}
	if resp == nil {
		finish(0, true)
		return resp, err
	}
	if resp.Body == nil {
		finish(resp.StatusCode, resp.StatusCode < 200 || resp.StatusCode >= 300)
		return resp, nil
	}
	resp.Body = &observedBody{ReadCloser: resp.Body, status: resp.StatusCode, finish: finish}
	return resp, nil
}

type observedBody struct {
	io.ReadCloser
	status int
	failed atomic.Bool
	finish func(int, bool)
}

func (b *observedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.failed.Store(true)
	}
	return n, err
}
func (b *observedBody) Close() error {
	err := b.ReadCloser.Close()
	b.finish(b.status, b.failed.Load() || err != nil || b.status < 200 || b.status >= 300)
	return err
}
