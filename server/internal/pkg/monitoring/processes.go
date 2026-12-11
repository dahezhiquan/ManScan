package monitoring

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

// Process identifies a scanner launched by this server, without command arguments.
type Process struct {
	PID           int32
	TaskID        int64
	Phase         string
	StartedAt     time.Time
	CreatedMillis int64
}

// Processes tracks only explicitly registered scanner children.
type Processes struct {
	mu    sync.Mutex
	items map[int32]Process
}

// NewProcesses creates an independent process registry.
func NewProcesses() *Processes { return &Processes{items: make(map[int32]Process)} }

type processContext struct {
	registry *Processes
	taskID   int64
}
type processContextKey struct{}

// WithTask attaches process tracking to one scan task context.
func WithTask(ctx context.Context, registry *Processes, taskID int64) context.Context {
	return context.WithValue(ctx, processContextKey{}, processContext{registry, taskID})
}

// Track registers a started process and returns its lifecycle cleanup.
func Track(ctx context.Context, pid int, phase string) func() {
	owner, ok := ctx.Value(processContextKey{}).(processContext)
	if !ok || owner.registry == nil || pid <= 0 {
		return func() {}
	}
	p := Process{PID: int32(pid), TaskID: owner.taskID, Phase: phase, StartedAt: time.Now()}
	if child, err := process.NewProcessWithContext(ctx, p.PID); err == nil {
		if created, err := child.CreateTimeWithContext(ctx); err == nil {
			p.CreatedMillis = created
		}
	}
	owner.registry.mu.Lock()
	owner.registry.items[p.PID] = p
	owner.registry.mu.Unlock()
	return func() {
		owner.registry.mu.Lock()
		defer owner.registry.mu.Unlock()
		if current, ok := owner.registry.items[p.PID]; ok && current.StartedAt == p.StartedAt {
			delete(owner.registry.items, p.PID)
		}
	}
}

// Snapshot copies current registrations in stable order.
func (p *Processes) Snapshot() []Process {
	if p == nil {
		return []Process{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	items := make([]Process, 0, len(p.items))
	for _, item := range p.items {
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].PID < items[j].PID })
	return items
}
