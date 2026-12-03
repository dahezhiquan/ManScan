package contextargs

import "strings"

// IsUDPInput identifies an explicit UDP endpoint without discarding its transport.
func IsUDPInput(input string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(input)), "udp://")
}

// NetworkInput removes the transport marker only for legacy host/port parsers.
// Keep the original input in queues and caches so UDP and TCP remain distinct.
func NetworkInput(input string) string {
	if IsUDPInput(input) {
		return strings.TrimSpace(input)[len("udp://"):]
	}
	return input
}
