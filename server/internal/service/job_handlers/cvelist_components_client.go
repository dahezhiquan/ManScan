package job_handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"ManScan/server/internal/model/entity"
	"github.com/Masterminds/semver/v3"
)

var cvelistIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type cvelistSnapshot struct {
	Rejected      bool
	Components    []entity.VulnerabilityIntelligenceComponent
	EmptyProducts int
	NotAffected   int
}

type cvelistVersion struct {
	Version         string  `json:"version"`
	Status          string  `json:"status"`
	VersionType     string  `json:"versionType"`
	LessThan        *string `json:"lessThan"`
	LessThanOrEqual *string `json:"lessThanOrEqual"`
	Changes         []struct {
		At     string `json:"at"`
		Status string `json:"status"`
	} `json:"changes"`
}

func parseCvelistComponents(id string, body []byte) (*cvelistSnapshot, error) {
	var record struct {
		DataType    string `json:"dataType"`
		DataVersion string `json:"dataVersion"`
		Metadata    struct {
			ID    string `json:"cveId"`
			State string `json:"state"`
		} `json:"cveMetadata"`
		Containers struct {
			CNA *struct {
				Affected         []json.RawMessage `json:"affected"`
				Configurations   json.RawMessage   `json:"configurations"`
				CPEApplicability json.RawMessage   `json:"cpeApplicability"`
			} `json:"cna"`
		} `json:"containers"`
	}
	if err := json.Unmarshal(body, &record); err != nil {
		return nil, errors.New("CVE JSON 格式不合法")
	}
	if record.DataType != "CVE_RECORD" || record.Metadata.ID != id {
		return nil, errors.New("CVE JSON 类型或编号不一致")
	}
	switch record.DataVersion {
	case "5.0", "5.1", "5.1.0", "5.1.1", "5.2", "5.2.0":
	default:
		return nil, errors.New("不支持的 CVE JSON 版本")
	}
	result := &cvelistSnapshot{Components: []entity.VulnerabilityIntelligenceComponent{}}
	if record.Metadata.State == "REJECTED" {
		result.Rejected = true
		return result, nil
	}
	if record.Metadata.State != "PUBLISHED" || record.Containers.CNA == nil || record.Containers.CNA.Affected == nil {
		return nil, errors.New("CVE 缺少有效的 PUBLISHED CNA affected 快照")
	}
	seen := make(map[string]bool)
	for _, raw := range record.Containers.CNA.Affected {
		var item struct {
			Product       *string         `json:"product"`
			Vendor        *string         `json:"vendor"`
			CPE           []string        `json:"cpes"`
			DefaultStatus *string         `json:"defaultStatus"`
			Versions      json.RawMessage `json:"versions"`
		}
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, errors.New("CNA 产品条目格式不合法")
		}
		if item.Product == nil || strings.TrimSpace(*item.Product) == "" {
			result.EmptyProducts++
			continue
		}
		product := strings.TrimSpace(*item.Product)
		if strings.EqualFold(product, "n/a") || strings.EqualFold(product, "unknown") {
			result.EmptyProducts++
			continue
		}
		if utf8.RuneCountInString(product) > 2048 || (item.Vendor != nil && utf8.RuneCountInString(*item.Vendor) > 2048) {
			return nil, errors.New("CNA 产品或厂商名称超过 2048 字符")
		}
		versions, filtered, err := filterCvelistUnknownVersions(item.Versions)
		if err != nil {
			return nil, err
		}
		// Removing every placeholder must not turn an unknown version into an
		// all-versions match through defaultStatus=affected.
		if filtered && bytes.Equal(versions, []byte("[]")) {
			result.NotAffected++
			continue
		}
		item.Versions = versions
		affected, err := hasCvelistAffectedVersions(item.DefaultStatus, item.Versions)
		if err != nil {
			return nil, err
		}
		if !affected {
			result.NotAffected++
			continue
		}
		// Include container-level constraints: ignoring them could broaden the affected scope.
		var productObject map[string]json.RawMessage
		if err := json.Unmarshal(raw, &productObject); err != nil {
			return nil, err
		}
		productJSON, err := json.Marshal(product)
		if err != nil {
			return nil, err
		}
		productObject["product"] = productJSON
		if filtered {
			productObject["versions"] = item.Versions
		}
		canonical, err := json.Marshal(struct {
			Affected         map[string]json.RawMessage `json:"affected"`
			Configurations   json.RawMessage            `json:"configurations,omitempty"`
			CPEApplicability json.RawMessage            `json:"cpeApplicability,omitempty"`
		}{productObject, record.Containers.CNA.Configurations, record.Containers.CNA.CPEApplicability})
		if err != nil {
			return nil, err
		}
		// Decode and re-encode all nested objects for key-order-independent identity.
		var normalized any
		decoder := json.NewDecoder(bytes.NewReader(canonical))
		decoder.UseNumber()
		if err := decoder.Decode(&normalized); err != nil {
			return nil, err
		}
		canonical, err = json.Marshal(normalized)
		if err != nil {
			return nil, err
		}
		key := fmt.Sprintf("%x", sha256.Sum256(canonical))
		if seen[key] {
			continue
		}
		seen[key] = true
		result.Components = append(result.Components, entity.VulnerabilityIntelligenceComponent{
			VulnerabilityID: id, Source: "cvelist", ComponentKey: key, Product: product,
			Vendor: item.Vendor, CPE: item.CPE, DefaultStatus: item.DefaultStatus,
			Versions: item.Versions, AffectedRaw: canonical,
		})
	}
	return result, nil
}

// filterCvelistUnknownVersions removes placeholder versions while preserving
// complete rules and exceptions for the remaining entries.
func filterCvelistUnknownVersions(raw json.RawMessage) (json.RawMessage, bool, error) {
	if len(raw) == 0 {
		return raw, false, nil
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, false, errors.New("versions 格式不合法")
	}
	kept := make([]json.RawMessage, 0, len(entries))
	filtered := false
	for _, entry := range entries {
		var value struct {
			Version string `json:"version"`
		}
		if err := json.Unmarshal(entry, &value); err != nil {
			return nil, false, errors.New("versions 格式不合法")
		}
		version := strings.TrimSpace(value.Version)
		if strings.EqualFold(version, "n/a") || strings.EqualFold(version, "unknown") {
			filtered = true
			continue
		}
		kept = append(kept, entry)
	}
	if !filtered {
		return raw, false, nil
	}
	result, err := json.Marshal(kept)
	return result, true, err
}

func hasCvelistAffectedVersions(defaultStatus *string, raw json.RawMessage) (bool, error) {
	validStatus := func(s string) bool { return s == "affected" || s == "unaffected" || s == "unknown" }
	if defaultStatus != nil && !validStatus(*defaultStatus) {
		return false, errors.New("defaultStatus 不合法")
	}
	var versions []cvelistVersion
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &versions); err != nil {
			return false, errors.New("versions 格式不合法")
		}
	}
	affected := false
	defaultApplies := true
	for _, v := range versions {
		if strings.TrimSpace(v.Version) == "" || !validStatus(v.Status) {
			return false, errors.New("版本缺少有效 version/status")
		}
		if v.LessThan != nil && v.LessThanOrEqual != nil {
			return false, errors.New("版本范围存在两个上限")
		}
		upper := v.LessThan
		if upper == nil {
			upper = v.LessThanOrEqual
		}
		if upper != nil && (strings.TrimSpace(*upper) == "" || strings.TrimSpace(v.VersionType) == "") {
			return false, errors.New("版本范围缺少上限或 versionType")
		}
		if v.LessThan != nil && sameCvelistVersion(v.VersionType, *v.LessThan, v.Version) && v.Version != "*" {
			return false, errors.New("版本范围为空")
		}
		if len(v.Changes) > 0 && upper == nil {
			return false, errors.New("单版本规则不能包含 changes")
		}
		if err := validateCvelistSemverRange(v, upper); err != nil {
			return false, err
		}
		status := v.Status
		changePoints := make(map[string]bool)
		for _, change := range v.Changes {
			if strings.TrimSpace(change.At) == "" || !validStatus(change.Status) {
				return false, errors.New("版本 changes 格式不合法")
			}
			if changePoints[change.At] {
				return false, errors.New("版本 changes 包含重复状态切换点")
			}
			changePoints[change.At] = true
			if sameCvelistVersion(v.VersionType, change.At, v.Version) {
				status = change.Status
			}
		}
		if status == "affected" {
			affected = true
		}
		for _, change := range v.Changes {
			if change.Status == "affected" && (v.LessThan == nil || !sameCvelistVersion(v.VersionType, change.At, *v.LessThan)) {
				affected = true
			}
		}
		if v.Version == "*" && (upper == nil || *upper == "*") {
			defaultApplies = false
		}
	}
	return affected || (defaultApplies && defaultStatus != nil && *defaultStatus == "affected"), nil
}

// Only semver declares a comparison algorithm we can validate here. Other ecosystems
// retain their source rules without pretending lexical order is version order.
func validateCvelistSemverRange(v cvelistVersion, upper *string) error {
	if v.VersionType != "semver" {
		return nil
	}
	var start, end, previous *semver.Version
	var err error
	if v.Version != "*" {
		start, err = semver.NewVersion(v.Version)
		if err != nil {
			return errors.New("semver 起始版本不合法")
		}
	}
	if upper != nil && *upper != "*" {
		end, err = semver.NewVersion(*upper)
		if err != nil {
			return errors.New("semver 上限版本不合法")
		}
	}
	if start != nil && end != nil && (start.GreaterThan(end) || (start.Equal(end) && v.LessThan != nil)) {
		return errors.New("semver 版本范围倒置或为空")
	}
	for _, change := range v.Changes {
		point, err := semver.NewVersion(change.At)
		if err != nil {
			return errors.New("semver 状态切换版本不合法")
		}
		if (start != nil && point.LessThan(start)) || (end != nil && point.GreaterThan(end)) || (previous != nil && !point.GreaterThan(previous)) {
			return errors.New("semver 状态切换点越界或未严格递增")
		}
		previous = point
	}
	return nil
}

func sameCvelistVersion(versionType, left, right string) bool {
	if left == right {
		return true
	}
	if versionType != "semver" {
		return false
	}
	a, err := semver.NewVersion(left)
	if err != nil {
		return false
	}
	b, err := semver.NewVersion(right)
	return err == nil && a.Equal(b)
}
