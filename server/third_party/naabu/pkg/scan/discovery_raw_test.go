package scan

import (
	"errors"
	"testing"

	"github.com/projectdiscovery/naabu/v2/pkg/privileges"
	"github.com/projectdiscovery/naabu/v2/pkg/routing"
)

// This router is only a non-nil capability marker; no test sends network traffic.
type discoveryTestRouter struct{ routing.Router }

func TestDiscoveryRequiresRawTransportWithoutConnectFallback(t *testing.T) {
	originalRouter, originalPrivilege := PkgRouter, privileges.IsPrivileged
	originalEnsure, originalBuild := ensureRawInfraFn, buildHandlerFn
	t.Cleanup(func() {
		PkgRouter, privileges.IsPrivileged = originalRouter, originalPrivilege
		ensureRawInfraFn, buildHandlerFn = originalEnsure, originalBuild
	})
	failure := errors.New("fixture raw initialization denied")
	for _, mode := range []string{"capture_failure", "socket_failure", "no_privileges", "no_route", "unsupported_build", "success", "ordinary_syn_fallback"} {
		t.Run(mode, func(t *testing.T) {
			PkgRouter, privileges.IsPrivileged = discoveryTestRouter{}, true
			ensureRawInfraFn = func() error { return nil }
			buildHandlerFn = func() (*ListenHandler, error) { return NewListenHandler(), nil }
			switch mode {
			case "capture_failure", "ordinary_syn_fallback":
				ensureRawInfraFn = func() error { return failure }
			case "socket_failure":
				buildHandlerFn = func() (*ListenHandler, error) { return nil, failure }
			case "no_privileges":
				privileges.IsPrivileged = false
			case "no_route":
				PkgRouter = nil
			case "unsupported_build":
				buildHandlerFn = nil
			}
			attempts := 0
			o := &Options{ScanType: TypeSyn, RequireRaw: mode != "ordinary_syn_fallback", OnProbe: func(bool) { attempts++ }}
			s, err := NewScanner(o)
			if s != nil {
				t.Cleanup(func() {
					if err := s.Close(); err != nil {
						t.Error(err)
					}
					if err := s.IPRanger.Close(); err != nil {
						t.Error(err)
					}
				})
			}
			if mode == "success" || mode == "ordinary_syn_fallback" {
				if err != nil || s == nil {
					t.Fatalf("scanner=%v error=%v", s, err)
				}
				want := TypeSyn
				if mode == "ordinary_syn_fallback" {
					want = TypeConnect
				}
				if s.ScanType != want {
					t.Fatalf("scan type=%s want=%s", s.ScanType, want)
				}
			} else {
				if err == nil || s != nil || o.ScanType != TypeSyn {
					t.Fatalf("discovery silently fell back: scanner=%v type=%s error=%v", s, o.ScanType, err)
				}
				if (mode == "capture_failure" || mode == "socket_failure") && !errors.Is(err, failure) {
					t.Fatalf("lost initialization cause: %v", err)
				}
			}
			if attempts != 0 {
				t.Fatalf("initialization sent %d probes", attempts)
			}
		})
	}
}
