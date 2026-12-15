package cryptoinventory

import (
	"fmt"
	"slices"
	"strings"
)

// SummaryReport is the compact template-facing report. Raw attempts stay in Report.
type SummaryReport struct {
	Observed    bool              `json:"observed"`
	Endpoint    string            `json:"endpoint"`
	Attempts    int               `json:"attempts"`
	Truncated   bool              `json:"truncated"`
	Limitations []string          `json:"limitations"`
	Evidence    []ProtocolSummary `json:"evidence"`
}

// ProtocolSummary stores each certificate/key once and references it from exchanges.
// Status is the strongest observation; Outcomes retains the other observation counts.
type ProtocolSummary struct {
	Protocol          string               `json:"protocol"`
	ServerName        string               `json:"server_name,omitempty"`
	Status            string               `json:"status"`
	Outcomes          map[string]int       `json:"outcomes"`
	KeyExchange       string               `json:"key_exchange,omitempty"`
	Certificates      []SummaryCertificate `json:"certificates,omitempty"`
	CertificateChains []SummaryChain       `json:"certificate_chains,omitempty"`
	HostKeys          []SummaryHostKey     `json:"host_keys,omitempty"`
	Exchanges         []SummaryExchange    `json:"exchanges,omitempty"`
	OfferedKex        []string             `json:"offered_kex,omitempty"`
	OfferedHostKeys   []string             `json:"offered_host_keys,omitempty"`
	Extensions        []string             `json:"extensions,omitempty"`
	Issues            []SummaryIssue       `json:"issues,omitempty"`
}

// SummaryCertificate omits SANs and chain position, which belongs to SummaryChain.
type SummaryCertificate struct {
	CertificateMetadata
	ID        string    `json:"id"`
	SHA256    string    `json:"sha256"`
	PublicKey PublicKey `json:"public_key"`
	Error     string    `json:"error,omitempty"`
}

// SummaryChain references certificates in peer-sent order, leaf first.
type SummaryChain struct {
	ID           string   `json:"id"`
	Certificates []string `json:"certificates"`
}

// SummaryHostKey identifies a distinct SSH wire-format host key.
type SummaryHostKey struct {
	ID string `json:"id"`
	PublicKey
}

// SummaryExchange merges suites/profiles only when their evidence and key material agree.
type SummaryExchange struct {
	Status            string   `json:"status"`
	Version           string   `json:"version,omitempty"`
	KeyExchange       string   `json:"key_exchange,omitempty"`
	CertificateChain  string   `json:"certificate_chain,omitempty"`
	HostKey           string   `json:"host_key,omitempty"`
	HostKeyAlgorithms []string `json:"host_key_algorithms,omitempty"`
	Ciphers           []string `json:"ciphers,omitempty"`
	Profiles          []string `json:"profiles,omitempty"`
	Count             int      `json:"count"`
}

// SummaryIssue aggregates repeated failures without treating them as negotiated support.
type SummaryIssue struct {
	Status           string   `json:"status"`
	Version          string   `json:"version,omitempty"`
	CertificateChain string   `json:"certificate_chain,omitempty"`
	HostKey          string   `json:"host_key,omitempty"`
	Message          string   `json:"message"`
	Profiles         []string `json:"profiles,omitempty"`
	Count            int      `json:"count"`
}

type summaryGroup struct{ protocol, name, ikeGroup string }
type exchangeGroup struct{ status, version, kex, chain, key string }
type issueGroup struct{ status, version, chain, key, message string }

type summaryBuilder struct {
	result    ProtocolSummary
	certs     map[string]string
	chains    map[string]string
	keys      map[string]string
	exchanges map[exchangeGroup]int
	issues    map[issueGroup]int
	kex       []string
}

// Summary removes repeated certificate chains and merges equivalent observations.
// It keeps the evidence envelope used by existing templates and never emits SANs.
func (r Report) Summary() SummaryReport {
	result := SummaryReport{Observed: r.Observed, Endpoint: r.Endpoint, Attempts: r.Attempts, Truncated: r.Truncated, Limitations: slices.Clone(r.Limitations), Evidence: []ProtocolSummary{}}
	groups := map[summaryGroup]int{}
	var builders []*summaryBuilder
	for _, e := range r.Evidence {
		group := summaryGroup{protocol: e.Protocol, name: e.ServerName}
		// Existing IKE templates require one concrete key_exchange per row.
		if e.Protocol == "ikev2" {
			group.ikeGroup = e.KeyExchange
		}
		index, ok := groups[group]
		if !ok {
			index = len(builders)
			groups[group] = index
			builders = append(builders, &summaryBuilder{
				result: ProtocolSummary{Protocol: e.Protocol, ServerName: e.ServerName, Outcomes: map[string]int{}},
				certs:  map[string]string{}, chains: map[string]string{}, keys: map[string]string{}, exchanges: map[exchangeGroup]int{}, issues: map[issueGroup]int{},
			})
		}
		builders[index].add(e)
	}
	for _, b := range builders {
		if len(b.kex) == 1 {
			b.result.KeyExchange = b.kex[0]
		}
		result.Evidence = append(result.Evidence, b.result)
	}
	return result
}

func (b *summaryBuilder) add(e Evidence) {
	b.result.Outcomes[e.Status]++
	if b.result.Status == "" || statusRank(e.Status) > statusRank(b.result.Status) {
		b.result.Status = e.Status
	}
	b.result.OfferedKex = mergeStrings(b.result.OfferedKex, e.OfferedKex...)
	b.result.OfferedHostKeys = mergeStrings(b.result.OfferedHostKeys, e.OfferedHostKeys...)
	b.result.Extensions = mergeStrings(b.result.Extensions, e.Extensions...)
	chain := b.addChain(e.Certificates)
	key := ""
	if e.HostKey != nil {
		fingerprint := e.HostKey.SHA256
		if fingerprint == "" {
			fingerprint = fmt.Sprintf("%#v", *e.HostKey)
		}
		var ok bool
		key, ok = b.keys[fingerprint]
		if !ok {
			key = fmt.Sprintf("k%d", len(b.result.HostKeys)+1)
			b.keys[fingerprint] = key
			b.result.HostKeys = append(b.result.HostKeys, SummaryHostKey{ID: key, PublicKey: *e.HostKey})
		}
	}
	if e.KeyExchange != "" {
		b.kex = mergeStrings(b.kex, e.KeyExchange)
	}
	if chain != "" || key != "" || e.KeyExchange != "" || e.Cipher != "" {
		group := exchangeGroup{e.Status, e.Version, e.KeyExchange, chain, key}
		index, ok := b.exchanges[group]
		if !ok {
			index = len(b.result.Exchanges)
			b.exchanges[group] = index
			b.result.Exchanges = append(b.result.Exchanges, SummaryExchange{Status: e.Status, Version: e.Version, KeyExchange: e.KeyExchange, CertificateChain: chain, HostKey: key})
		}
		exchange := &b.result.Exchanges[index]
		exchange.Ciphers = mergeStrings(exchange.Ciphers, e.Cipher)
		exchange.Profiles = mergeStrings(exchange.Profiles, e.Profile)
		exchange.HostKeyAlgorithms = mergeStrings(exchange.HostKeyAlgorithms, e.HostKeyAlgorithm)
		exchange.Count++
	}
	if e.Error != "" {
		group := issueGroup{e.Status, e.Version, chain, key, e.Error}
		index, ok := b.issues[group]
		if !ok {
			index = len(b.result.Issues)
			b.issues[group] = index
			b.result.Issues = append(b.result.Issues, SummaryIssue{Status: e.Status, Version: e.Version, CertificateChain: chain, HostKey: key, Message: e.Error})
		}
		issue := &b.result.Issues[index]
		issue.Profiles = mergeStrings(issue.Profiles, e.Profile)
		issue.Count++
	}
}

func (b *summaryBuilder) addChain(certs []Certificate) string {
	if len(certs) == 0 {
		return ""
	}
	ids := make([]string, 0, len(certs))
	for _, cert := range certs {
		id, ok := b.certs[cert.SHA256]
		if !ok {
			id = fmt.Sprintf("c%d", len(b.result.Certificates)+1)
			b.certs[cert.SHA256] = id
			b.result.Certificates = append(b.result.Certificates, SummaryCertificate{CertificateMetadata: cert.CertificateMetadata, ID: id, SHA256: cert.SHA256, PublicKey: cert.PublicKey, Error: cert.Error})
		}
		ids = append(ids, id)
	}
	fingerprint := strings.Join(ids, ",")
	id, ok := b.chains[fingerprint]
	if !ok {
		id = fmt.Sprintf("chain%d", len(b.result.CertificateChains)+1)
		b.chains[fingerprint] = id
		b.result.CertificateChains = append(b.result.CertificateChains, SummaryChain{ID: id, Certificates: ids})
	}
	return id
}

func mergeStrings(values []string, additions ...string) []string {
	for _, value := range additions {
		if value != "" && !slices.Contains(values, value) {
			values = append(values, value)
		}
	}
	return values
}

func statusRank(status string) int {
	switch status {
	case "negotiated":
		return 5
	case "key_exchange_received", "key_received":
		return 4
	case "certificate_received":
		return 3
	case "offered":
		return 2
	default:
		return 1
	}
}
