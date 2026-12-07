package scan

import (
	"time"

	"github.com/projectdiscovery/naabu/v2/pkg/result"
	"github.com/projectdiscovery/networkpolicy"
)

const (
	TypeSyn     = "s"
	TypeConnect = "c"
)

// Options of the scan
type Options struct {
	// RequireRaw rejects unavailable raw transports instead of falling back to Connect.
	RequireRaw           bool
	Timeout              time.Duration
	Retries              int
	Rate                 int
	PortThreshold        int
	ExcludeCdn           bool
	OutputCdn            bool
	ExcludedIps          []string
	Proxy                string
	ProxyAuth            string
	Stream               bool
	OnProbe              func(verification bool)
	OnReceive            result.ResultFn
	ScanType             string
	NetworkPolicyOptions *networkpolicy.Options
	// PortState also records ports that answered with a reset as closed.
	PortState bool
}
