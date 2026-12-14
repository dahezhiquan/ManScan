// Package automaticscan implements automatic technology based template
// execution for a nuclei instance.
//
// First wappalyzer based technology detection is performed and templates
// are executed based on the results found. The results of wappalyzer
// technology detection are lowercased while complete technology names are
// preserved, and are then used as tags for the execution of the templates.
//
// Example -
//
//	"Amazon Web Services,Jenkins,Atlassian Jira" -> "amazon web services,jenkins,atlassian jira".
//
// Wappalyzergo (https://github.com/projectdiscovery/wappalyzergo) is used for wappalyzer tech
// detection.
//
// Static TCP vulnerability templates reuse failed port probes from the same
// target's completed fingerprint phase. All candidate endpoints must have
// failed before a template is skipped. Unknown or open endpoints, HTTP service
// ports, dynamic addresses and non-TCP templates keep their normal execution.
// These in-memory results have no expiry within the target scan and are not
// shared with other targets or persisted across scans.
//
// The logic is very simple and can be further improved to increase the coverage of
// this mode of nuclei execution.
package automaticscan
