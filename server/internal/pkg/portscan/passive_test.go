package portscan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
)

func passiveTestWorker(t *testing.T, endpoint string) Scanner {
	t.Helper()
	t.Setenv("MANSCAN_TEST_SHODAN_URL", endpoint)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return &workerScanner{executable: executable}
}

func passiveTestConfig() dto.PortScanConfig {
	return dto.PortScanConfig{
		Enabled: true, Passive: true, PortMode: "custom", Ports: "80,443",
		Rate: new(100), Concurrency: new(2), TimeoutMS: new(100), Retries: new(1),
	}
}

// Exercise naabu itself, including HTTP failures, filtering and the worker wire protocol.
func TestPortScanPassiveNaabuFiltersAndContinues(t *testing.T) {
	var mu sync.Mutex
	queries := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/192.0.2.1":
			w.WriteHeader(http.StatusTooManyRequests)
		case "/192.0.2.2":
			w.WriteHeader(http.StatusNotFound)
		case "/192.0.2.4":
			w.WriteHeader(http.StatusInternalServerError)
		case "/192.0.2.7":
			if _, err := io.WriteString(w, "invalid json"); err != nil {
				t.Errorf("write fixture: %v", err)
			}
		case "/192.0.2.3", "/192.0.2.6", "/2001:db8::1":
			// The native HTTP timeout is independent of the 100ms port-probe timeout.
			time.Sleep(200 * time.Millisecond)
			if _, err := io.WriteString(w, `{"ports":[0,22,80,443,443,65536]}`); err != nil {
				t.Errorf("write fixture: %v", err)
			}
		default:
			t.Errorf("queried an excluded or private target: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	s := passiveTestWorker(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	targets := []string{
		"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7",
		"192.0.2.3", "2001:db8::1", "10.77.0.1", "127.0.0.1", "169.254.77.1",
		"fc00::1", "fe80::1", "::1", "::ffff:10.77.0.2", "example.test",
	}
	exclusions := []string{"192.0.2.5", "192.0.2.3:80", "192.0.2.6:80", "192.0.2.6:443", "[2001:db8::1]:80"}
	found := make(map[Finding]int)
	report, err := s.Scan(ctx, passiveTestConfig(), targets, exclusions, func(f Finding) error {
		found[f]++
		return nil
	}, func(DiscoveryProgress) error {
		t.Error("passive mode started active host discovery")
		return nil
	})
	if err != nil || report.Partial || report.Targets != 14 {
		t.Fatalf("report=%+v error=%v", report, err)
	}
	want := map[Finding]int{
		{IP: "192.0.2.3", Port: 443, Protocol: "tcp", Passive: true}:   1,
		{IP: "2001:db8::1", Port: 443, Protocol: "tcp", Passive: true}: 1,
	}
	if !reflect.DeepEqual(found, want) {
		t.Fatalf("findings=%+v, want=%+v", found, want)
	}
	mu.Lock()
	defer mu.Unlock()
	wantQueries := map[string]int{
		"/192.0.2.1": 1, "/192.0.2.2": 1, "/192.0.2.3": 1,
		"/192.0.2.4": 1, "/192.0.2.6": 1, "/192.0.2.7": 1, "/2001:db8::1": 1,
	}
	if !reflect.DeepEqual(queries, wantQueries) {
		t.Fatalf("queries=%v, want=%v", queries, wantQueries)
	}
}

func TestPortScanPassiveNaabuRetriesNetworkFailure(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Errorf("hijack fixture: %v", err)
				return
			}
			if err := conn.Close(); err != nil {
				t.Errorf("close fixture: %v", err)
			}
			return
		}
		if _, err := io.WriteString(w, `{"ports":[443]}`); err != nil {
			t.Errorf("write fixture: %v", err)
		}
	}))
	defer server.Close()
	s := passiveTestWorker(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var found []Finding
	_, err := s.Scan(ctx, passiveTestConfig(), []string{"192.0.2.1"}, nil, func(f Finding) error {
		found = append(found, f)
		return nil
	}, nil)
	if err != nil || calls.Load() != 2 || len(found) != 1 || !found[0].Passive {
		t.Fatalf("calls=%d findings=%+v error=%v", calls.Load(), found, err)
	}
}

func TestPortScanPassiveWorkerCancellation(t *testing.T) {
	started := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	s := passiveTestWorker(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := s.Scan(ctx, passiveTestConfig(), []string{"192.0.2.1"}, nil, func(Finding) error {
			return errors.New("unexpected finding from blocked request")
		}, nil)
		done <- err
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("worker stopped before querying: %v", err)
	case <-ctx.Done():
		t.Fatal("worker did not start the passive query")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel error=%v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("passive worker did not terminate promptly")
	}
}

func TestPortScanPassiveWorkerCallbackFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.WriteString(w, `{"ports":[80,443]}`); err != nil {
			t.Errorf("write fixture: %v", err)
		}
	}))
	defer server.Close()
	s := passiveTestWorker(t, server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	failure := errors.New("finding consumer failed")
	calls := 0
	_, err := s.Scan(ctx, passiveTestConfig(), []string{"192.0.2.1"}, nil, func(Finding) error {
		calls++
		return failure
	}, nil)
	if !errors.Is(err, failure) || errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("callback calls=%d error=%v", calls, err)
	}
}
