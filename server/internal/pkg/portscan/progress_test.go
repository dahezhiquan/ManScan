package portscan

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ManScan/server/internal/model/dto"
	"github.com/projectdiscovery/naabu/v2/pkg/runner"
)

func TestRequestProgressReportsEveryTenSecondsAndFlushesBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var events []RequestProgress
		var mu sync.Mutex
		snapshot := func() []RequestProgress {
			mu.Lock()
			defer mu.Unlock()
			return append([]RequestProgress(nil), events...)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ctx = WithRequestProgress(ctx, func(p RequestProgress) error {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, p)
			return nil
		})
		tracker := newRequestTracker(ctx, cancel)
		closed := false
		defer func() {
			if !closed {
				_ = tracker.close(false)
			}
		}()
		synctest.Wait()
		tracker.begin("host_discovery", 100)
		tracker.mu.Lock()
		tracker.groupTotal = 100
		tracker.mu.Unlock()
		for i := 0; i < 2; i++ {
			tracker.probe(false)
			time.Sleep(9 * time.Second)
			synctest.Wait()
			// Finishing small exclusion groups must not bypass the interval.
			tracker.flush(false)
			if events := snapshot(); len(events) != i+1 {
				t.Fatalf("early output: %+v", events)
			}
			time.Sleep(time.Second)
			synctest.Wait()
			if events := snapshot(); len(events) != i+2 || events[len(events)-1].Requests != int64(i+1) {
				t.Fatalf("missing ten-second output: %+v", events)
			}
		}
		time.Sleep(time.Second)
		tracker.begin("port_scan", 200)
		if events := snapshot(); len(events) != 4 || events[3].StageTotal != 200 {
			t.Fatalf("stage transition delayed: %+v", events)
		}
		synctest.Wait()
		tracker.probe(false)
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if events := snapshot(); len(events) != 4 {
			t.Fatalf("early output after transition: %+v", events)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if events := snapshot(); len(events) != 5 || events[4].Requests != 3 {
			t.Fatalf("interval not reset at transition: %+v", events)
		}
		tracker.probe(false)
		// Cancellation still flushes counters accrued since the last tick.
		if err := tracker.close(false); err != nil {
			t.Fatal(err)
		}
		closed = true
		if events := snapshot(); len(events) != 6 || events[5].Requests != 4 {
			t.Fatalf("final counters lost: %+v", events)
		}
	})
}

func TestPortConfigurationEstimateAcrossGroups(t *testing.T) {
	for _, mode := range []string{"connect", "syn", "udp"} {
		t.Run(mode, func(t *testing.T) {
			c, err := Normalize(&dto.PortScanConfig{PortMode: "custom", Ports: "80,443", ScanMode: mode, Retries: new(3)})
			if err != nil {
				t.Fatal(err)
			}
			options := []runner.Options{
				optionsFor(*c, targetGroup{hosts: []string{"192.0.2.1"}, blocked: []string{"443"}}, nil),
				optionsFor(*c, targetGroup{hosts: []string{"192.0.2.2", "192.0.2.3"}}, nil),
			}
			total, err := estimateGroups(options)
			if err != nil || total != 15 {
				t.Fatalf("estimate=%d error=%v", total, err)
			}
		})
	}
}

func TestPortRequestCountersIncludeFailuresRetriesAndVerification(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var accepted atomic.Int64
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	openPort := listener.Addr().(*net.TCPAddr).Port
	c := dto.PortScanConfig{Enabled: true, PortMode: "custom", Ports: fmt.Sprintf("%d,%d", openPort, closedPort), Rate: new(100), Retries: new(2), TimeoutMS: new(100), WarmUpSeconds: new(1), Verify: true}
	var events []RequestProgress
	ctx := WithRequestProgress(context.Background(), func(p RequestProgress) error { events = append(events, p); return nil })
	_, err = NewScanner().Scan(ctx, c, []string{"127.0.0.1"}, nil, func(Finding) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	final := events[len(events)-1]
	// One successful probe, two refused probes and one verification dial;
	// the second open-port retry is skipped but completes estimated work.
	if final.Requests != 4 || final.TotalRequests != 5 || final.CompletedRequests != 5 || !final.Finished || accepted.Load() != 2 {
		t.Fatalf("progress=%+v accepted=%d", final, accepted.Load())
	}
	for i, p := range events {
		if i > 0 && (p.Requests < events[i-1].Requests || p.TotalRequests < events[i-1].TotalRequests) {
			t.Fatalf("non-monotonic counters: %+v", events)
		}
	}
}

func TestPortRequestCountersPassiveWorkerRetry(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		_, err := io.WriteString(w, `{"ports":[443]}`)
		if err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	s := passiveTestWorker(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var final RequestProgress
	ctx = WithRequestProgress(ctx, func(p RequestProgress) error { final = p; return nil })
	_, err := s.Scan(ctx, passiveTestConfig(), []string{"192.0.2.1"}, nil, func(Finding) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if final.Requests != calls.Load() || final.Requests != 2 || final.TotalRequests != 2 || !final.Finished {
		t.Fatalf("progress=%+v calls=%d", final, calls.Load())
	}
}

func TestPortRequestCountersExcludedTargets(t *testing.T) {
	c := dto.PortScanConfig{Enabled: true, PortMode: "custom", Ports: "80", Retries: new(1)}
	var final RequestProgress
	ctx := WithRequestProgress(context.Background(), func(p RequestProgress) error { final = p; return nil })
	_, err := NewScanner().Scan(ctx, c, []string{"192.0.2.1"}, []string{"192.0.2.1:80"}, func(Finding) error { t.Fatal("excluded finding"); return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if final.Requests != 0 || final.TotalRequests != 0 {
		t.Fatalf("excluded requests: %+v", final)
	}
}

func TestPortRequestCountersUDPDatagrams(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var datagrams atomic.Int64
	go func() {
		buffer := make([]byte, 1024)
		for {
			_, addr, err := listener.ReadFrom(buffer)
			if err != nil {
				return
			}
			datagrams.Add(1)
			if _, err := listener.WriteTo([]byte("fixture"), addr); err != nil {
				return
			}
		}
	}()
	c := dto.PortScanConfig{Enabled: true, ScanMode: "udp", PortMode: "custom", Ports: fmt.Sprint(listener.LocalAddr().(*net.UDPAddr).Port), Rate: new(100), Retries: new(2), TimeoutMS: new(100), WarmUpSeconds: new(1)}
	var final RequestProgress
	ctx := WithRequestProgress(context.Background(), func(p RequestProgress) error { final = p; return nil })
	_, err = NewScanner().Scan(ctx, c, []string{"127.0.0.1"}, nil, func(Finding) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if datagrams.Load() != 1 || final.Requests != datagrams.Load() || final.TotalRequests != 2 {
		t.Fatalf("datagrams=%d progress=%+v", datagrams.Load(), final)
	}
}

func TestPortRequestCountersPartialBudget(t *testing.T) {
	c := dto.PortScanConfig{Enabled: true, PortMode: "custom", Ports: "1-10", Rate: new(1), Retries: new(2), TimeoutMS: new(100), WarmUpSeconds: new(1), MaxRuntimeSeconds: new(1)}
	var final RequestProgress
	ctx := WithRequestProgress(context.Background(), func(p RequestProgress) error { final = p; return nil })
	report, err := NewScanner().Scan(ctx, c, []string{"127.0.0.1"}, nil, func(Finding) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Partial || final.Requests == 0 || final.Requests >= 20 || final.TotalRequests != final.Requests {
		t.Fatalf("report=%+v progress=%+v", report, final)
	}
}

func TestDiscoveryRequestEstimateHonorsMethodsAndExclusions(t *testing.T) {
	c, err := Normalize(&dto.PortScanConfig{Enabled: true, HostDiscovery: true, PortMode: "custom", Ports: "80,443"})
	if err != nil {
		t.Fatal(err)
	}
	// Default discovery has two ICMP probes and two SYN plus two ACK probes
	// per host. Excluding port 443 removes its SYN and ACK probes as well.
	o := discoveryOptions(*c, targetGroup{hosts: []string{"192.0.2.1", "192.0.2.2"}, blocked: []string{"443"}}, nil)
	total, err := estimateRequests(&o)
	if err != nil || total != 8 {
		t.Fatalf("estimate=%d error=%v", total, err)
	}
}
