package dto

// ScanReport is the presentation data used by the embedded Word report template.
type ScanReport struct {
	Title, Company, EvaluatedAt, TaskName, Strategy           string
	StartedAt, FinishedAt, Duration, AliveSummary             string
	VulnerabilitySummary, URLCount, Requests, Risk            string
	Scope                                                     string
	AssetRisks, OperatingSystems, Services, Types, Severities []ScanReportStatistic
	TopVulnerabilities                                        []ScanReportVulnerability
	Assets                                                    []ScanReportAsset
	Vulnerabilities                                           []ScanReportVulnerability
	Totals                                                    ScanReportCounts
}

// ScanReportStatistic describes one row of a report distribution.
type ScanReportStatistic struct {
	Index      int
	Name       string
	Count      int
	Percentage string
}

// ScanReportCounts contains counts recomputed from the exported findings.
type ScanReportCounts struct {
	Total, Critical, High, Medium, Low, Info, Unknown int
}

// ScanReportAsset describes an endpoint represented by the exported findings.
type ScanReportAsset struct {
	Index                            int
	Name, Title, Framework, OS, Risk string
	URLCount                         int
	Counts                           ScanReportCounts
}

// ScanReportVulnerability is one finding; each location retains its own details.
type ScanReportVulnerability struct {
	Index, Count                                                            int
	Name, Severity, Type, TemplateID, Status                                string
	Description, Impact, Remediation, CVSS, FirstFound, LastFound, Location string
}
