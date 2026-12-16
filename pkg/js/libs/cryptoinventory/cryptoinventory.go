// Package cryptoinventory exposes bounded cryptographic inventory to templates.
package cryptoinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"ManScan/pkg/cryptoinventory"
	libnet "ManScan/pkg/js/libs/net"
	"ManScan/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/retryabledns"
)

// Probe returns deduplicated JSON inventory for the current target only.
func Probe(ctx context.Context, host string, port int, optionsJSON string) (string, error) {
	// Goja injects its context values into a fresh context; the actual session
	// context carries cancellation, deadlines and the per-attempt accounting hook.
	if session, ok := ctx.Value("ctx").(context.Context); ok {
		id, _ := ctx.Value("executionId").(string)
		ctx = context.WithValue(session, "executionId", id)
	}
	if len(optionsJSON) > 65536 {
		return "", errors.New("inventory options too large")
	}
	var options cryptoinventory.Options
	decoder := json.NewDecoder(strings.NewReader(optionsJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&options); err != nil {
		return "", err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return "", errors.New("unexpected trailing inventory options")
	}
	id, _ := ctx.Value("executionId").(string)
	dialers := protocolstate.GetDialersWithId(id)
	if id == "" || dialers == nil || dialers.Fastdialer == nil {
		return "", errors.New("inventory requires initialized scanner dialers")
	}
	if err := validateInventoryHost(host, dialers.NetworkPolicy, dialers.Fastdialer.GetDNSData); err != nil {
		return "", err
	}
	report, err := cryptoinventory.Scan(ctx, host, port, options, libnet.Dial)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(report.Summary())
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// validateInventoryHost uses the same DNS resolver/cache as the connection path.
// IsHostAllowed uses the system resolver and conflates DNS failure with denial.
// Keep this check for proxy connections, where the dialer validates the proxy IP.
func validateInventoryHost(host string, policy *networkpolicy.NetworkPolicy, resolve func(string) (*retryabledns.DNSData, error)) error {
	if policy == nil || !policy.Validate(host) {
		return protocolstate.ErrHostDenied.Msgf(host)
	}
	data, err := resolve(host)
	if err != nil {
		return fmt.Errorf("inventory DNS resolution failed for %s: %w", host, err)
	}
	if data == nil || len(data.A)+len(data.AAAA) == 0 {
		return fmt.Errorf("inventory DNS resolution returned no addresses for %s", host)
	}
	for _, addresses := range [][]string{data.A, data.AAAA} {
		for _, address := range addresses {
			if policy.Validate(address) {
				return nil
			}
		}
	}
	return protocolstate.ErrHostDenied.Msgf(host)
}
