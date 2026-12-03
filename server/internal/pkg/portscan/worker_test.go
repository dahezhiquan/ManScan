package portscan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == WorkerArgument {
		if err := RunWorker(context.Background(), os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestPortScanWorkerCancellation(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := &workerScanner{executable: executable}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = s.Scan(ctx, dto.PortScanConfig{Enabled: true, PortMode: "full", Rate: new(1)}, []string{"127.0.0.1"}, nil, func(Finding) error { return nil })
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("cancel error=%v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("worker was not terminated promptly")
	}
}

type passiveTransport func(*http.Request) (*http.Response, error)

func (f passiveTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPortScanPassiveFiltersAndReportsErrors(t *testing.T) {
	config, err := Normalize(&dto.PortScanConfig{Enabled: true, Passive: true, PortMode: "custom", Ports: "80,443"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	s := &sdkScanner{passiveClient: &http.Client{Transport: passiveTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://internetdb.shodan.io/192.0.2.1" {
			t.Fatalf("unexpected external query: %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ports":[80,443,22]}`)), Header: make(http.Header)}, nil
	})}}
	var found []Finding
	_, err = s.Scan(context.Background(), *config, []string{"192.0.2.1", "10.77.0.1", "example.test"}, []string{"192.0.2.1:80"}, func(f Finding) error { found = append(found, f); return nil })
	if err != nil || calls != 1 || len(found) != 1 || found[0].Port != 443 || !found[0].Passive {
		t.Fatalf("found=%v calls=%d error=%v", found, calls, err)
	}
	s.passiveClient = &http.Client{Transport: passiveTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 429, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
	})}
	if _, err := s.Scan(context.Background(), *config, []string{"192.0.2.1"}, nil, func(Finding) error { return nil }); err == nil {
		t.Fatal("query failure reported as success")
	}
}
