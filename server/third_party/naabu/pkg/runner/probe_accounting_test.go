package runner

import "testing"

func TestSYNBatchProbeAccountingRetainedTail(t *testing.T) {
	count := 0
	s := &SYNSender{onProbe: func() { count++ }}
	s.recordBatchAttempts(10)
	// A partial send retains four already-attempted probes. A later flush
	// retries those four and submits three newly queued probes.
	s.batchCounted = 4
	s.recordBatchAttempts(7)
	s.recordBatchAttempts(7)
	if count != 13 {
		t.Fatalf("attempts=%d, want 13 unique logical probes", count)
	}
	s.batchCounted = 0
	s.recordBatchAttempts(2)
	if count != 15 {
		t.Fatalf("attempts=%d, want 15", count)
	}
}
