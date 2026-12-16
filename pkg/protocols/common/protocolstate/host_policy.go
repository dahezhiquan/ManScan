package protocolstate

import (
	"context"
	"fmt"
	"net"
	"strings"

	"ManScan/pkg/utils/expand"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/networkpolicy"
)

// HostPolicy keeps literal target exclusions separate from resolved-IP exclusions.
type HostPolicy struct {
	Target   *networkpolicy.NetworkPolicy
	Resolved *networkpolicy.NetworkPolicy
}

// NewHostPolicy preserves independent local-network restrictions in both modes.
func NewHostPolicy(exclusions []string, ignoreResolvedIPs, restrictLocal bool) (*HostPolicy, error) {
	var deny []string
	for _, rule := range exclusions {
		if asn.IsASN(rule) {
			deny = append(deny, expand.ASN(rule)...)
		} else {
			deny = append(deny, rule)
		}
	}
	var local []string
	if restrictLocal {
		local = append(local, networkpolicy.DefaultIPv4DenylistRanges...)
		local = append(local, networkpolicy.DefaultIPv6DenylistRanges...)
	}
	target, err := networkpolicy.New(networkpolicy.Options{DenyList: append(deny, local...)})
	if err != nil {
		return nil, err
	}
	resolved := target
	if ignoreResolvedIPs {
		resolved, err = networkpolicy.New(networkpolicy.Options{DenyList: local})
		if err != nil {
			return nil, err
		}
	}
	return &HostPolicy{Target: target, Resolved: resolved}, nil
}

// ConfigureDialer enforces target rules before connecting to an allowed address.
func (p *HostPolicy) ConfigureDialer(options *fastdialer.Options) {
	options.NetworkPolicy = p.Resolved
	options.OnValidateTarget = func(host, ip, port string) error {
		if !p.Target.Validate(host) || !p.Target.Validate(net.JoinHostPort(host, port)) || !p.Resolved.Validate(ip) {
			return ErrHostDenied.Msgf(host)
		}
		return nil
	}
}

// DialContext applies the same exclusions to HTTP preflight, including redirects.
// Resolve before dialing so the address checked is exactly the address connected.
func (p *HostPolicy) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !p.Target.Validate(host) || !p.Target.Validate(address) {
		return nil, ErrHostDenied.Msgf(host)
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, address := range addresses {
		ip := address.String()
		if !p.Resolved.Validate(ip) {
			continue
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip, port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no allowed address for %s", host)
}

// PolicyForAddress returns full exclusions for literal IPs, and the resolved-IP
// policy for domain targets. Older manually constructed dialers retain strict mode.
func (d *Dialers) PolicyForAddress(host string) *networkpolicy.NetworkPolicy {
	if net.ParseIP(strings.Trim(host, "[]")) != nil || d.ResolvedIPPolicy == nil {
		return d.NetworkPolicy
	}
	return d.ResolvedIPPolicy
}
