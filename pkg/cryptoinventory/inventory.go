// Package cryptoinventory collects unauthenticated, bounded cryptographic evidence.
package cryptoinventory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Options bounds enumeration to the supplied target and its own SNI only.
type Options struct {
	Protocol       string   `json:"protocol"`
	ServerNames    []string `json:"server_names,omitempty"`
	DiscoverNames  bool     `json:"discover_names,omitempty"` // Deprecated: accepted but ignored.
	MaxNames       int      `json:"max_names,omitempty"`      // Deprecated: accepted but ignored.
	MaxAttempts    int      `json:"max_attempts,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	BudgetSeconds  int      `json:"budget_seconds,omitempty"`
	ALPN           []string `json:"alpn,omitempty"`
}

// Evidence distinguishes completed handshakes, peer declarations and failed probes.
type Evidence struct {
	Protocol         string        `json:"protocol"`
	ServerName       string        `json:"server_name,omitempty"`
	Profile          string        `json:"profile,omitempty"`
	Status           string        `json:"status"`
	Error            string        `json:"error,omitempty"`
	Version          string        `json:"version,omitempty"`
	Cipher           string        `json:"cipher,omitempty"`
	KeyExchange      string        `json:"key_exchange,omitempty"`
	HostKeyAlgorithm string        `json:"host_key_algorithm,omitempty"`
	OfferedKex       []string      `json:"offered_kex,omitempty"`
	OfferedHostKeys  []string      `json:"offered_host_keys,omitempty"`
	Extensions       []string      `json:"extensions,omitempty"`
	Certificates     []Certificate `json:"certificates,omitempty"`
	HostKey          *PublicKey    `json:"host_key,omitempty"`
}

// Report always carries coverage limitations, including early budget exhaustion.
type Report struct {
	Endpoint    string     `json:"endpoint"`
	Observed    bool       `json:"observed"`
	Attempts    int        `json:"attempts"`
	Truncated   bool       `json:"truncated"`
	Limitations []string   `json:"limitations"`
	Evidence    []Evidence `json:"evidence"`
}

// DialFunc must apply the caller's DNS, network policy, proxy and accounting rules.
type DialFunc func(context.Context, string, string) (net.Conn, error)

type attemptHookKey struct{}

// WithAttemptHook attaches the scanner's rate limit and progress accounting.
func WithAttemptHook(ctx context.Context, hook func(context.Context) error) context.Context {
	return context.WithValue(ctx, attemptHookKey{}, hook)
}

type scanner struct {
	ctx    context.Context
	dial   DialFunc
	opts   Options
	report Report
	names  []string
}

var errBudget = errors.New("inventory attempt or time budget exhausted")

// Scan probes one endpoint. It never authenticates or sends application credentials.
func Scan(ctx context.Context, host string, port int, opts Options, dial DialFunc) (Report, error) {
	if host == "" || strings.ContainsAny(host, "\r\n\x00/") || port < 1 || port > 65535 || dial == nil {
		return Report{}, errors.New("invalid inventory endpoint or dialer")
	}
	if opts.Protocol == "" {
		opts.Protocol = "auto"
	}
	if !slices.Contains([]string{"auto", "tls", "ssh", "smtp", "imap", "pop3", "ftp", "ldap", "postgres", "quic", "dtls", "ikev2"}, opts.Protocol) {
		return Report{}, errors.New("unsupported inventory protocol")
	}
	if opts.MaxAttempts == 0 {
		opts.MaxAttempts = 256
	}
	if opts.TimeoutSeconds == 0 {
		opts.TimeoutSeconds = 3
	}
	if opts.BudgetSeconds == 0 {
		opts.BudgetSeconds = 120
	}
	if opts.MaxAttempts < 1 || opts.MaxAttempts > 1024 || opts.TimeoutSeconds < 1 || opts.TimeoutSeconds > 30 || opts.BudgetSeconds < 1 || opts.BudgetSeconds > 600 || len(opts.ServerNames) > 32 || len(opts.ALPN) > 16 {
		return Report{}, errors.New("inventory limits out of range")
	}
	for _, name := range opts.ServerNames {
		if !validName(name) {
			return Report{}, errors.New("invalid SNI name")
		}
		if !strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(host, ".")) {
			return Report{}, errors.New("SNI must match the inventory target; other names are not scanned")
		}
	}
	for _, proto := range opts.ALPN {
		if len(proto) == 0 || len(proto) > 255 {
			return Report{}, errors.New("invalid ALPN")
		}
	}
	deadline := time.Now().Add(time.Duration(opts.BudgetSeconds) * time.Second)
	// Return partial evidence before the enclosing JavaScript runtime interrupts.
	if outer, ok := ctx.Deadline(); ok && outer.Add(-time.Second).Before(deadline) {
		deadline = outer.Add(-time.Second)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	s := &scanner{ctx: ctx, dial: dial, opts: opts, report: Report{Endpoint: net.JoinHostPort(host, strconv.Itoa(port)), Evidence: []Evidence{}}}
	s.limit("Only the supplied target and its own SNI are tested, using sampled client profiles and client-supported algorithms; a failed probe is not proof of absence.")
	s.names = []string{""}
	if validName(host) && net.ParseIP(host) == nil {
		s.names = []string{strings.ToLower(strings.TrimSuffix(host, "."))}
	}
	protocol := opts.Protocol
	if protocol == "auto" {
		protocol = map[int]string{21: "ftp", 25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 389: "ldap", 5432: "postgres", 22: "ssh"}[port]
		if protocol == "" {
			s.scanTLS("tls")
			if !s.report.Observed {
				s.scanSSH()
			}
			return s.finish(), nil
		}
	}
	switch protocol {
	case "ssh":
		s.scanSSH()
	case "quic":
		s.scanQUIC()
	case "dtls":
		s.scanDTLS()
	case "ikev2":
		s.scanIKE(port == 4500)
	default:
		s.scanTLS(protocol)
	}
	return s.finish(), nil
}

func (s *scanner) finish() Report {
	if s.budgetExpired() {
		s.report.Truncated = true
	}
	if s.report.Truncated {
		s.limit("Enumeration stopped at an attempt or time limit; coverage is partial.")
	}
	return s.report
}

func (s *scanner) budgetExpired() bool {
	// Socket deadlines may fire before the context timer publishes its error.
	deadline, ok := s.ctx.Deadline()
	return s.ctx.Err() != nil || (ok && !time.Now().Before(deadline))
}

func (s *scanner) limit(message string) {
	if !slices.Contains(s.report.Limitations, message) {
		s.report.Limitations = append(s.report.Limitations, message)
	}
}

func (s *scanner) add(e Evidence) {
	if len(e.Certificates) > 0 || e.HostKey != nil || len(e.OfferedHostKeys) > 0 || len(e.OfferedKex) > 0 || e.KeyExchange != "" {
		s.report.Observed = true
	}
	// SANs describe certificate coverage, not additional inventory targets.
	for i := range e.Certificates {
		e.Certificates[i].DNSNames = nil
	}
	s.report.Evidence = append(s.report.Evidence, e)
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func (s *scanner) connect(network string) (net.Conn, context.Context, func(), error) {
	if s.report.Attempts >= s.opts.MaxAttempts || s.budgetExpired() {
		s.report.Truncated = true
		return nil, s.ctx, func() {}, errBudget
	}
	s.report.Attempts++
	ctx, cancel := context.WithTimeout(s.ctx, time.Duration(s.opts.TimeoutSeconds)*time.Second)
	if hook, ok := ctx.Value(attemptHookKey{}).(func(context.Context) error); ok {
		if err := hook(ctx); err != nil {
			cancel()
			return nil, ctx, func() {}, err
		}
	}
	conn, err := s.dial(ctx, network, s.report.Endpoint)
	if err != nil {
		cancel()
		return nil, ctx, func() {}, err
	}
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		cancel()
		return nil, ctx, func() {}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return conn, ctx, func() { stop(); _ = conn.Close(); cancel() }, nil
}

func failure(e *Evidence, err error) {
	if err != nil {
		e.Error = fmt.Sprintf("%.512s", err.Error())
		if e.Status == "" {
			e.Status = "failed"
		}
	}
}
