package automaticscan

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ManScan/pkg/protocols/common/contextargs"
	"ManScan/pkg/protocols/common/portutil"
	"ManScan/pkg/protocols/network/networkclientpool"
	"ManScan/pkg/templates"
)

type fingerprintPortResult struct {
	once   sync.Once
	open   bool
	failed atomic.Bool
}

type fingerprintPortProbe struct {
	service  *Service
	input    string
	httpPort string
	enabled  bool
	mu       sync.Mutex
	results  map[string]*fingerprintPortResult
	dial     func(context.Context, string) (net.Conn, error)
}

func (s *Service) newFingerprintPortProbe(input *contextargs.MetaInput) *fingerprintPortProbe {
	p := &fingerprintPortProbe{service: s, results: make(map[string]*fingerprintPortResult)}
	if input == nil || contextargs.IsUDPInput(input.Input) || s.opts == nil || s.opts.Options == nil {
		return p
	}
	p.input = input.Input
	parsed, err := url.Parse(input.Input)
	if err != nil {
		return p
	}
	if parsed.Scheme == "http" || parsed.Scheme == "https" {
		p.enabled = parsed.Hostname() != ""
		p.httpPort = parsed.Port()
		if p.httpPort == "" {
			if parsed.Scheme == "https" {
				p.httpPort = "443"
			} else {
				p.httpPort = "80"
			}
		}
	} else if state, ok := s.fingerprintCache.Lookup(input.Input); ok && state.HTTPAliveKnown && state.HTTPAlive {
		p.enabled = true
		parsed, err = url.Parse("https://" + input.Input)
		if err != nil || parsed.Hostname() == "" {
			p.enabled = false
			return p
		}
		p.httpPort = parsed.Port()
		if p.httpPort == "" {
			p.httpPort = "443"
		}
	}
	if !p.enabled {
		return p
	}
	dialer, err := networkclientpool.Get(s.opts.Options, &networkclientpool.Configuration{CustomDialer: s.opts.CustomFastdialer})
	if err != nil || dialer == nil {
		p.enabled = false
		return p
	}
	p.dial = func(ctx context.Context, address string) (net.Conn, error) { return dialer.Dial(ctx, "tcp", address) }
	return p
}

// skipTemplate only skips templates whose complete set of TCP endpoints is
// known and unavailable. Mixed, dynamic and non-TCP templates remain intact.
func (p *fingerprintPortProbe) skipTemplate(t *templates.Template) bool {
	addresses := p.templateAddresses(t)
	if len(addresses) == 0 {
		return false
	}
	for address := range addresses {
		if p.isOpen(address) {
			return false
		}
	}
	return true
}

// skipTemplateWithCachedFailures never probes new endpoints. Only completed
// failures from this target's fingerprint phase can skip mapped templates.
// Results have no expiry and live only for this automatic scan of the target.
func (p *fingerprintPortProbe) skipTemplateWithCachedFailures(t *templates.Template) bool {
	if t == nil || t.Flow != "" || len(t.Workflows) > 0 {
		return false
	}
	addresses := p.templateAddresses(t)
	if len(addresses) == 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for address := range addresses {
		result := p.results[address]
		if result == nil || !result.failed.Load() {
			return false
		}
	}
	return true
}

// templateAddresses resolves only static TCP endpoints outside the HTTP service.
func (p *fingerprintPortProbe) templateAddresses(t *templates.Template) map[string]struct{} {
	if p == nil || !p.enabled || t == nil || t.SelfContained || len(t.RequestsNetwork) == 0 || len(t.RequestsHTTP)+len(t.RequestsDNS)+len(t.RequestsFile)+len(t.RequestsHeadless)+len(t.RequestsSSL)+len(t.RequestsWebsocket)+len(t.RequestsWHOIS)+len(t.RequestsCode)+len(t.RequestsJavascript) != 0 {
		return nil
	}
	addresses := make(map[string]struct{})
	for _, req := range t.RequestsNetwork {
		if req == nil || req.SelfContained || req.Port == "" || len(req.Address) == 0 {
			return nil
		}
		for _, address := range req.Address {
			if address != "{{Hostname}}" && address != "tls://{{Hostname}}" {
				return nil
			}
		}
		for _, raw := range strings.Split(req.Port, ",") {
			port, err := portutil.ResolvePort(strings.TrimSpace(raw))
			if err != nil {
				return nil
			}
			candidate := contextargs.NewWithInput(context.Background(), p.input)
			if candidate.UseNetworkPort(port, req.ExcludePorts) != nil {
				return nil
			}
			value := candidate.MetaInput.Input
			if !strings.Contains(value, "://") {
				value = "http://" + value
			}
			u, err := url.Parse(value)
			if err != nil || u.Hostname() == "" || u.Port() == "" {
				return nil
			}
			if u.Port() == p.httpPort {
				return nil
			}
			addresses[net.JoinHostPort(u.Hostname(), u.Port())] = struct{}{}
		}
	}
	return addresses
}

func (p *fingerprintPortProbe) isOpen(address string) bool {
	p.mu.Lock()
	result := p.results[address]
	if result == nil {
		result = &fingerprintPortResult{}
		p.results[address] = result
	}
	p.mu.Unlock()
	result.once.Do(func() {
		timeout := time.Duration(p.service.opts.Options.Timeout) * time.Second
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		for i := 0; i < 3; i++ {
			p.service.opts.RateLimitTake()
			if p.service.totalGate != nil {
				p.service.totalGate.Add(1)
			}
			if p.service.opts.Progress != nil {
				p.service.opts.Progress.IncrementActualRequests()
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			conn, err := p.dial(ctx, address)
			cancel()
			if p.service.opts.Progress != nil {
				p.service.opts.Progress.IncrementRequests()
			}
			if err == nil {
				_ = conn.Close()
				result.open = true
				return
			}
		}
		result.failed.Store(true)
	})
	return result.open
}
