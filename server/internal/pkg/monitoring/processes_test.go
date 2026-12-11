package monitoring

import (
	"context"
	"os"
	"sync"
	"testing"
)

func TestProcessesRegistrationAndCleanup(t *testing.T) {
	registry := NewProcesses()
	ctx := WithTask(context.Background(), registry, 42)
	stop := Track(ctx, os.Getpid(), "scan")
	got := registry.Snapshot()
	if len(got) != 1 || got[0].TaskID != 42 || got[0].Phase != "scan" || got[0].CreatedMillis <= 0 {
		t.Fatal("process registration missing")
	}
	replacement := Track(ctx, os.Getpid(), "fingerprint")
	stop()
	if got := registry.Snapshot(); len(got) != 1 || got[0].Phase != "fingerprint" {
		t.Fatal("old cleanup removed new registration")
	}
	replacement()
	replacement()
	if len(registry.Snapshot()) != 0 {
		t.Fatal("stale process retained")
	}
	Track(context.Background(), os.Getpid(), "scan")()
}
func TestProcessesConcurrentSnapshots(t *testing.T) {
	registry := NewProcesses()
	ctx := WithTask(context.Background(), registry, 42)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); stop := Track(ctx, os.Getpid(), "scan"); _ = registry.Snapshot(); stop() }()
	}
	wg.Wait()
	if len(registry.Snapshot()) != 0 {
		t.Fatal("registration leaked")
	}
}
