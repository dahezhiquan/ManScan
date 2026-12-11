package service

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"ManScan/server/internal/model/dto"
)

func TestSOCDiagnosticTransportClassificationHidesDetails(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want string
	}{
		{"canceled", context.Canceled, "canceled"},
		{"deadline", context.DeadlineExceeded, "timeout"},
		{"dns", &net.DNSError{Err: "private-detail", Name: "private.example.test"}, "dns"},
		{"certificate", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, "tls_certificate"},
		{"connection", &net.OpError{Op: "dial", Err: errors.New("private-detail")}, "connection"},
		{"other", errors.New("session=fictional-secret"), "transport"},
	} {
		t.Run(test.name, func(t *testing.T) {
			wrapped := &url.Error{Op: "Post", URL: "https://private.example.test/?token=fictional-secret", Err: test.err}
			if got := socTransportReason(wrapped); got != test.want {
				t.Fatalf("classification=%s", got)
			}
			failure := newSOCFailure(ErrSOCReceiverLookup, "receiver_lookup", socTransportReason(wrapped), 0)
			if !errors.Is(failure, ErrSOCReceiverLookup) || failure.Error() != ErrSOCReceiverLookup.Error() {
				t.Fatal("changed public error contract")
			}
			raw, err := json.Marshal(SOCFailureDiagnostic(failure))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "private") || strings.Contains(string(raw), "secret") {
				t.Fatal("diagnostic contains private detail")
			}
		})
	}
	unknown := SOCFailureDiagnostic(errors.New("session=fictional-secret"))
	if unknown.Stage != "unknown" || unknown.Reason != "unclassified" {
		t.Fatal("unknown error was exposed")
	}
}

func TestSOCDiagnosticLookupAndCreateFailures(t *testing.T) {
	for _, test := range []struct {
		name, stage, body, reason string
		status, diagnosticStatus  int
		code                      *int64
	}{
		{"lookup HTTP", "receiver_lookup", "private upstream response", "http_status", 502, 502, nil},
		{"lookup login page", "receiver_lookup", "<html>session=fictional-secret</html>", "invalid_json", 200, 0, nil},
		{"lookup field type", "receiver_lookup", `{"code":"200","result":[]}`, "response_field_type", 200, 0, nil},
		{"lookup missing code", "receiver_lookup", `{"result":[]}`, "missing_code", 200, 0, nil},
		{"lookup business code", "receiver_lookup", `{"code":0,"result":[]}`, "business_rejected", 200, 0, socTestCode(0)},
		{"lookup missing result", "receiver_lookup", `{"code":200}`, "missing_result", 200, 0, nil},
		{"lookup match", "receiver_lookup", `{"code":200,"result":[]}`, "employee_match_count", 200, 0, nil},
		{"lookup department", "receiver_lookup", `{"code":200,"result":[{"username":"fictional_owner","organizationName":""}]}`, "invalid_department", 200, 0, nil},
		{"create redirect", "create", "", "authentication_or_redirect", 302, 302, nil},
		{"create missing status", "create", `{}`, "missing_status", 200, 0, nil},
		{"create data type", "create", `{"status":0,"data":"fictional"}`, "response_field_type", 200, 0, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc, keys, _ := newSOCServiceTest(t)
			addSOCKey(t, keys, svc.platformURL, "session=fictional-secret")
			calls := 0
			svc.client.Transport = socTransportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if test.stage == "create" && r.URL.Path == "/"+socUserInfoPath {
					return socJSONResponse(200, `{"code":200,"result":[{"username":"fictional_owner","organizationName":"示例部门"}]}`), nil
				}
				return socJSONResponse(test.status, test.body), nil
			})
			_, err := svc.Create(context.Background(), dto.CreateSOCVulnerabilityRequest{Receiver: "fictional_owner"})
			detail := SOCFailureDiagnostic(err)
			if detail.Stage != test.stage || detail.Reason != test.reason || detail.HTTPStatus != test.diagnosticStatus {
				t.Fatalf("diagnostic=%+v", detail)
			}
			if test.code != nil && (detail.BusinessCode == nil || *detail.BusinessCode != *test.code) {
				t.Fatal("lost upstream business code")
			}
			wantCalls := 1
			if test.stage == "create" {
				wantCalls = 2
			}
			if calls != wantCalls {
				t.Fatalf("unexpected retry/create: %d calls", calls)
			}
		})
	}
}

func TestSOCDiagnosticCookieConfiguration(t *testing.T) {
	svc, keys, _ := newSOCServiceTest(t)
	_, err := svc.Create(context.Background(), dto.CreateSOCVulnerabilityRequest{})
	if detail := SOCFailureDiagnostic(err); detail.Stage != "cookie" || detail.Reason != "platform_not_found" {
		t.Fatalf("diagnostic=%+v", detail)
	}
	addSOCKey(t, keys, svc.platformURL, "session=fictional-one")
	addSOCKey(t, keys, svc.platformURL, "session=fictional-two")
	_, err = svc.Create(context.Background(), dto.CreateSOCVulnerabilityRequest{})
	if detail := SOCFailureDiagnostic(err); detail.Stage != "cookie" || detail.Reason != "duplicate_platform" {
		t.Fatalf("diagnostic=%+v", detail)
	}
}

func socTestCode(value int64) *int64 { return &value }
