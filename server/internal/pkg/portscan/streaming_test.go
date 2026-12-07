package portscan

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
)

func streamingTCPListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return l
}

// Use the real worker transport: a finding must arrive before the SDK's final
// warm-up, not just before Scan returns after batching its final output.
func TestPortScanWorkerStreamsDiscoveriesBeforeCompletion(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, mode string
		verify     bool
	}{
		{name: "tcp", mode: "connect"},
		{name: "tcp_verification", mode: "connect", verify: true},
		{name: "udp", mode: "udp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var port int
			proto := "tcp"
			if tc.mode == "udp" {
				l, err := net.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = l.Close() })
				port, proto = l.LocalAddr().(*net.UDPAddr).Port, "udp"
				go func() {
					buffer := make([]byte, 1024)
					for {
						_, addr, err := l.ReadFrom(buffer)
						if err != nil {
							return
						}
						if _, err := l.WriteTo([]byte("fixture"), addr); err != nil {
							return
						}
					}
				}()
			} else {
				port = streamingTCPListener(t).Addr().(*net.TCPAddr).Port
			}
			c := dto.PortScanConfig{Enabled: true, ScanMode: tc.mode, PortMode: "custom", Ports: strconv.Itoa(port), Verify: tc.verify, Retries: new(2), Rate: new(100), TimeoutMS: new(100), WarmUpSeconds: new(2)}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			type observed struct {
				finding Finding
				at      time.Time
			}
			type outcome struct {
				findings []Finding
				err      error
				at       time.Time
			}
			first := make(chan observed, 1)
			done := make(chan outcome, 1)
			go func() {
				var findings []Finding
				_, err := (&workerScanner{executable: executable}).Scan(ctx, c, []string{"127.0.0.1"}, nil, func(f Finding) error {
					if len(findings) == 0 {
						first <- observed{f, time.Now()}
					}
					findings = append(findings, f)
					return nil
				}, nil)
				done <- outcome{findings, err, time.Now()}
			}()
			var live observed
			select {
			case live = <-first:
			case <-ctx.Done():
				t.Fatal("no live finding before deadline")
			}
			want := Finding{IP: "127.0.0.1", Port: port, Protocol: proto, PendingVerification: tc.verify}
			if live.finding != want {
				t.Fatalf("live=%+v want=%+v", live.finding, want)
			}
			select {
			case final := <-done:
				if final.err != nil {
					t.Fatal(final.err)
				}
				if final.at.Sub(live.at) < 1500*time.Millisecond {
					t.Fatal("finding was delayed until final output instead of streaming before warm-up")
				}
				wantCount := 1
				if tc.verify {
					wantCount++
				}
				if len(final.findings) != wantCount {
					t.Fatalf("duplicate or missing findings: %+v", final.findings)
				}
				want.PendingVerification = false
				if final.findings[len(final.findings)-1] != want {
					t.Fatalf("unexpected accepted result: %+v", final.findings)
				}
			case <-ctx.Done():
				t.Fatal("worker did not complete")
			}
		})
	}
}

func TestPortScanLiveCandidateDoesNotBypassVerification(t *testing.T) {
	l := streamingTCPListener(t)
	c := dto.PortScanConfig{Enabled: true, PortMode: "custom", Ports: strconv.Itoa(l.Addr().(*net.TCPAddr).Port), Verify: true, Retries: new(1), Rate: new(100), TimeoutMS: new(100), WarmUpSeconds: new(1)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var findings []Finding
	_, err := NewScanner().Scan(ctx, c, []string{"127.0.0.1"}, nil, func(f Finding) error {
		findings = append(findings, f)
		// Closing after the live discovery makes the later verification fail.
		if f.PendingVerification {
			return l.Close()
		}
		return nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || !findings[0].PendingVerification {
		t.Fatalf("unverified candidate was accepted or not streamed: %+v", findings)
	}
}

func TestPortScanLiveCallbackFailureStopsFurtherFindings(t *testing.T) {
	l := streamingTCPListener(t)
	failure := errors.New("live consumer failed")
	c := dto.PortScanConfig{Enabled: true, PortMode: "custom", Ports: strconv.Itoa(l.Addr().(*net.TCPAddr).Port), Verify: true, Retries: new(2), Rate: new(100), TimeoutMS: new(100), WarmUpSeconds: new(1)}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	calls := 0
	_, err := NewScanner().Scan(ctx, c, []string{"127.0.0.1"}, nil, func(f Finding) error {
		calls++
		if !f.PendingVerification {
			t.Error("callback was delayed until final verification")
		}
		return failure
	}, nil)
	if !errors.Is(err, failure) || calls != 1 {
		t.Fatalf("calls=%d error=%v", calls, err)
	}
}
