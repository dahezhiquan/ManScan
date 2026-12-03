package dto

// PortScanConfig configures the optional naabu stage independently of the main scanner.
// Pointer values distinguish an omitted setting from an explicitly supplied zero.
type PortScanConfig struct {
	Enabled             bool     `json:"enabled"`
	PortMode            string   `json:"port_mode"`
	Ports               string   `json:"ports"`
	ScanMode            string   `json:"scan_mode"`
	Rate                *int     `json:"rate,omitempty"`
	Concurrency         *int     `json:"concurrency,omitempty"`
	SYNWorkers          *int     `json:"syn_workers,omitempty"`
	TimeoutMS           *int     `json:"timeout_ms,omitempty"`
	Retries             *int     `json:"retries,omitempty"`
	WarmUpSeconds       *int     `json:"warm_up_seconds,omitempty"`
	MaxRuntimeSeconds   *int     `json:"max_runtime_seconds,omitempty"`
	HostDiscovery       bool     `json:"host_discovery"`
	DiscoveryMethods    []string `json:"discovery_methods"`
	DiscoverySYNPorts   string   `json:"discovery_syn_ports"`
	DiscoveryACKPorts   string   `json:"discovery_ack_ports"`
	Verify              bool     `json:"verify"`
	Passive             bool     `json:"passive"`
	TimingTemplate      *int     `json:"timing_template,omitempty"`
	SmartScan           bool     `json:"smart_scan"`
	PredictionThreshold *int     `json:"prediction_threshold,omitempty"`
	NoPortPriority      bool     `json:"no_port_priority"`
}
