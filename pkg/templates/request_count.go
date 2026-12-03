package templates

import (
	"strings"

	"ManScan/pkg/protocols/common/contextargs"
	templateTypes "ManScan/pkg/templates/types"
)

// SupportsTarget restricts explicit UDP endpoints to UDP-capable JavaScript templates.
// Untyped inputs keep the existing template selection behavior.
func (template *Template) SupportsTarget(input string) bool {
	if template == nil {
		return false
	}
	if !contextargs.IsUDPInput(input) {
		return true
	}
	return template.SupportsUDP()
}

// SupportsUDP selects UDP-tagged JavaScript templates without TCP or other request types.
func (template *Template) SupportsUDP() bool {
	if template == nil || template.SelfContained || template.Type() != templateTypes.JavascriptProtocol || template.HasHTTPRequest() || template.HasHeadlessRequest() || len(template.RequestsNetwork)+len(template.RequestsDNS)+len(template.RequestsSSL)+len(template.RequestsWebsocket)+len(template.RequestsWHOIS)+len(template.RequestsFile)+len(template.RequestsCode)+len(template.Workflows) > 0 {
		return false
	}
	udp := false
	for _, tag := range template.Info.Tags.ToSlice() {
		if strings.EqualFold(strings.TrimSpace(tag), "tcp") {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(tag), "udp") {
			udp = true
		}
	}
	return udp
}

// EstimatedRequestsForTarget adjusts network request counts for the target's effective endpoints.
func (template *Template) EstimatedRequestsForTarget(input string) int {
	if template == nil || !template.SupportsTarget(input) {
		return 0
	}
	count := template.TotalRequests
	if template.SelfContained || template.Flow != "" {
		return count
	}
	for _, request := range template.RequestsNetwork {
		if request != nil {
			count += request.EstimatedRequestsForTarget(input) - request.Requests()
		}
	}
	if count < 0 {
		return 0
	}
	return count
}
