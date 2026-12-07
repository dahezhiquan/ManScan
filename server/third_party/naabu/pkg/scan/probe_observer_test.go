//go:build linux || darwin

package scan

import (
	"sync/atomic"
	"testing"
	"time"
)

// Exercise the actual raw queue consumer without requiring raw socket
// privileges or sending traffic. Queueing must not count an unsent probe.
func TestProbeObserverRawQueueAndDrain(t *testing.T) {
	original := ArpRequestAsync
	defer func() { ArpRequestAsync = original }()
	entered, release := make(chan struct{}), make(chan struct{})
	ArpRequestAsync = func(string) { close(entered); <-release }
	var attempts atomic.Int64
	observer := NewProbeObserver(func(bool) { attempts.Add(1) })
	queue := make(chan *PkgSend, 1)
	observer.enqueue()
	queue <- &PkgSend{ListenHandler: &ListenHandler{ProbeObserver: observer}, ip: "192.0.2.1", flag: Arp}
	if attempts.Load() != 0 {
		t.Fatal("queue admission counted as network attempt")
	}
	workerDone := make(chan struct{})
	go func() { EthernetWriteWorker(queue); close(workerDone) }()
	<-entered
	if attempts.Load() != 1 {
		t.Fatalf("attempts=%d", attempts.Load())
	}
	drained := make(chan struct{})
	go func() { observer.Wait(); close(drained) }()
	select {
	case <-drained:
		t.Error("drained before probe completed")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	<-drained
	close(queue)
	<-workerDone
}
