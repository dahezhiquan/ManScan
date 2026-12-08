package job_handlers

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
)

func TestCVEListSkipsUnknownVersions(t *testing.T) {
	for _, version := range []string{"n/a", "N/A", " N/a ", "unknown", "UNKNOWN", "\tUnknown\n"} {
		for _, defaultStatus := range []string{"", "affected", "unaffected", "unknown"} {
			t.Run(version+"/"+defaultStatus, func(t *testing.T) {
				item := map[string]any{"product": "Example", "versions": []map[string]string{{"version": version, "status": "affected"}}}
				if defaultStatus != "" {
					item["defaultStatus"] = defaultStatus
				}
				affected, err := json.Marshal([]any{item})
				if err != nil {
					t.Fatal(err)
				}
				snapshot, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, string(affected)))
				if err != nil || len(snapshot.Components) != 0 || snapshot.NotAffected != 1 {
					t.Fatalf("snapshot=%+v err=%v", snapshot, err)
				}
			})
		}
	}
}

func TestCVEListMixedVersionsPreserveRules(t *testing.T) {
	for _, tc := range []struct {
		name, rules, defaultStatus string
		count                      int
	}{
		{"range and exceptions", `[{"version":"1.0","lessThan":"3.0","versionType":"custom","status":"affected","changes":[{"at":"2.0","status":"unaffected"}]},{"version":"1.5","status":"unaffected"}]`, "unaffected", 1},
		{"rpm fixed boundary", `[{"version":"0:1.2.3-4","lessThan":"*","versionType":"rpm","status":"unaffected"}]`, "affected", 1},
		{"only unaffected", `[{"version":"1.0","status":"unaffected"}]`, "unknown", 0},
		{"natural language", `[{"version":"1.x before 1.7.4","status":"affected"}]`, "unknown", 1},
		{"all versions explicit", `[{"version":"*","status":"affected"}]`, "unknown", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clean := `[{"product":"Example","defaultStatus":"` + tc.defaultStatus + `","versions":` + tc.rules + `}]`
			mixed := strings.Replace(clean, `"versions":[`, `"versions":[{"version":"n/a","status":"affected"},{"version":" UNKNOWN ","status":"affected"},`, 1)
			want, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, clean))
			if err != nil {
				t.Fatal(err)
			}
			got, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, mixed))
			if err != nil || len(got.Components) != tc.count {
				t.Fatalf("snapshot=%+v err=%v", got, err)
			}
			if tc.count == 0 {
				return
			}
			if got.Components[0].ComponentKey != want.Components[0].ComponentKey || !reflect.DeepEqual(got.Components[0].AffectedRaw, want.Components[0].AffectedRaw) {
				t.Fatal("filter changed remaining rules or component identity")
			}
			var actual, expected any
			if err := json.Unmarshal(got.Components[0].Versions, &actual); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.rules), &expected); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(actual, expected) {
				t.Fatalf("rules changed: %+v", actual)
			}
		})
	}
}

func TestCVEListUnknownVersionSyncCleansOldComponents(t *testing.T) {
	db := newCvelistTestDB(t)
	ctx := context.Background()
	if err := db.Create(&entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: testCvelistID}).Error; err != nil {
		t.Fatal(err)
	}
	for _, source := range []string{"cvelist", "vulnx"} {
		item := entity.VulnerabilityIntelligenceComponent{VulnerabilityID: testCvelistID, Source: source, ComponentKey: strings.Repeat("a", 64), Product: "Example", Versions: json.RawMessage(`[{"version":"n/a","status":"affected"}]`)}
		if err := db.Create(&item).Error; err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := parseCvelistComponents(testCvelistID, cvelistTestRecord(testCvelistID, `[{"product":"Example","versions":[{"version":"n/a","status":"affected"},{"version":"unknown","status":"affected"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	created, deleted, err := syncCvelistSnapshot(ctx, repository.NewCVEListComponentsRepository(db), testCvelistID, snapshot)
	if err != nil || created != 0 || deleted != 1 {
		t.Fatalf("created=%d deleted=%d err=%v", created, deleted, err)
	}
	var remaining []entity.VulnerabilityIntelligenceComponent
	if err := db.Find(&remaining).Error; err != nil {
		t.Fatal(err)
	}
	if len(remaining) != 1 || remaining[0].Source != "vulnx" {
		t.Fatalf("remaining=%+v", remaining)
	}
}
