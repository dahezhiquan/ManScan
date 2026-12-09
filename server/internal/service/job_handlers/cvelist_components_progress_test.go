package job_handlers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

func TestCVEListOverallProgress(t *testing.T) {
	for _, tc := range []struct {
		name      string
		after     string
		retries   bool
		empty     bool
		fail      bool
		allFail   bool
		wantStart int64
		wantFetch int
	}{
		{name: "multiple batches", wantFetch: 3},
		{name: "resume", after: "CVE-2099-10002", wantStart: 2, wantFetch: 1},
		{name: "retry both sides of cursor", after: "CVE-2099-10002", retries: true, wantStart: 1, wantFetch: 2},
		{name: "failed CVE counts as processed", fail: true, wantFetch: 3},
		{name: "all CVEs fail", allFail: true, wantFetch: 3},
		{name: "previous successes do not mask failed retry", after: "CVE-2099-10002", allFail: true, wantStart: 2, wantFetch: 1},
		{name: "empty", empty: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			db := newCvelistTestDB(t)
			rejected := " ReJeCtEd "
			records := []entity.VulnerabilityIntelligenceRecord{
				{Source: "vulnx", VulnerabilityID: "CVE-2099-10004", VulnStatus: &rejected},
				{Source: "other", VulnerabilityID: "CVE-2099-10004"},
				{Source: "avd", VulnerabilityID: "AVD-2099-10005"},
			}
			if !tc.empty {
				for _, id := range []string{testCvelistID, "CVE-2099-10002", "CVE-2099-10003"} {
					records = append(records, entity.VulnerabilityIntelligenceRecord{Source: "vulnx", VulnerabilityID: id})
				}
				records = append(records, entity.VulnerabilityIntelligenceRecord{Source: "other", VulnerabilityID: testCvelistID})
			}
			if err := db.Create(&records).Error; err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			dir := filepath.Join(root, "data/tmp/cvelist_components")
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			state := &cvelistCheckpoint{Version: cvelistCheckpointVersion, Archive: testCvelistAsset(), After: tc.after, Failures: map[string]string{}}
			if tc.after != "" {
				state.Stats = cvelistStats{Processed: 2, Created: 2}
				state.runSucceeded = 2
			}
			if tc.retries {
				for _, id := range []string{testCvelistID, "CVE-2099-10003", "CVE-2099-10004", "CVE-2099-99999", "invalid"} {
					state.Failures[id] = "previous failure"
				}
				// Attempt statistics must not inflate overall completion.
				state.Stats.Processed = 50
			}
			if err := writeCvelistJSON(filepath.Join(dir, "job-1.checkpoint.json"), state); err != nil {
				t.Fatal(err)
			}
			h := NewCVEListComponentsHandler(root, repository.NewCVEListComponentsRepository(db), nil, nil).(*cvelistComponentsHandler)
			calls := map[string]int{}
			h.sourceFn = func(context.Context, string, *cvelistArchiveAsset, int, service.ProgressReporter, cvelistGitHubAccess) (cvelistComponentSource, *cvelistArchiveAsset, error) {
				return cvelistTestSource{fn: func(_ context.Context, id string) (*cvelistSnapshot, error) {
					calls[id]++
					if tc.allFail || (tc.fail && id == testCvelistID) {
						return nil, errors.New("missing ZIP entry")
					}
					return &cvelistSnapshot{}, nil
				}}, testCvelistAsset(), nil
			}
			wantTotal := int64(3)
			if tc.empty {
				wantTotal = 0
			}
			var currents []int64
			finished := false
			finalMessage := ""
			reporter := githubProgressFunc(func(_ context.Context, current, total int64, phase, message string) error {
				if phase == "counting" {
					return nil
				}
				if total != wantTotal || current < 0 || current > total || !strings.Contains(message, "总体已处理") {
					t.Errorf("unexpected progress: %d/%d %s %s", current, total, phase, message)
				}
				if len(currents) > 0 && current < currents[len(currents)-1] {
					t.Errorf("progress regressed: %v -> %d", currents, current)
				}
				currents = append(currents, current)
				finished = phase == "finished"
				if finished {
					finalMessage = message
				}
				return nil
			})
			err := h.Execute(ctx, entity.ScheduledJob{ID: 1, ConfigJSON: `{"batch_size":1,"concurrency":1}`}, entity.ScheduledJobRun{ID: 1}, reporter)
			if (err != nil) != tc.allFail {
				t.Fatalf("execute: %v", err)
			}
			if tc.fail && !strings.Contains(finalMessage, "任务部分成功") {
				t.Fatalf("missing partial success message: %s", finalMessage)
			}
			for _, name := range []string{"job-1.checkpoint.json", "run-1.json"} {
				result, err := readCvelistCheckpoint(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				wantFailures := 0
				if tc.fail {
					wantFailures = 1
				} else if tc.allFail {
					wantFailures = tc.wantFetch
				}
				if len(result.Failures) != wantFailures || !result.Complete {
					t.Fatalf("%s result=%+v", name, result)
				}
			}
			if !finished || len(currents) == 0 || currents[0] != tc.wantStart || currents[len(currents)-1] != wantTotal {
				t.Fatalf("progress=%v finished=%v", currents, finished)
			}
			if len(calls) != tc.wantFetch {
				t.Fatalf("calls=%v", calls)
			}
			for id, count := range calls {
				if count != 1 {
					t.Errorf("CVE counted more than once: %s=%d", id, count)
				}
			}
		})
	}
}
