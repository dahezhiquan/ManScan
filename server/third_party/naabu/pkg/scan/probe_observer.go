package scan

import "sync"

// ProbeObserver counts logical probe attempts, not TCP handshake packets or
// operating-system retransmissions. Raw queue admission alone is not a probe.
type ProbeObserver struct {
	callback func(bool)
	pending  sync.WaitGroup
}

// NewProbeObserver leaves uninstrumented SDK callers unchanged.
func NewProbeObserver(callback func(bool)) *ProbeObserver {
	if callback == nil {
		return nil
	}
	return &ProbeObserver{callback: callback}
}

// Record records one fast SYN transmission attempt (including a batch flush).
func (p *ProbeObserver) Record() { p.record(false) }
func (p *ProbeObserver) record(verification bool) {
	if p != nil {
		p.callback(verification)
	}
}
func (p *ProbeObserver) enqueue() {
	if p != nil {
		p.pending.Add(1)
	}
}
func (p *ProbeObserver) done() {
	if p != nil {
		p.pending.Done()
	}
}

// Wait drains raw work submitted by this runner before final counters are read.
// Call only after this runner has stopped enqueueing probes.
func (p *ProbeObserver) Wait() {
	if p != nil {
		p.pending.Wait()
	}
}
