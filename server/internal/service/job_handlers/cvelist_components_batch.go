package job_handlers

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"ManScan/server/internal/model/entity"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
)

// Transaction grouping and parser buffering have independent limits.
const (
	cvelistDefaultWriteBatchSize = 100
	cvelistResultBufferSize      = 100
)

type cvelistSyncResult struct {
	id       string
	snapshot *cvelistSnapshot
	err      error
	created  int
	deleted  int64
	skipped  bool
}

type cvelistProgressError struct{ err error }

func (e *cvelistProgressError) Error() string { return e.err.Error() }
func (e *cvelistProgressError) Unwrap() error { return e.err }

// syncCvelistBatch atomically replaces a group; no counters escape a failed commit.
func syncCvelistBatch(ctx context.Context, repo repository.CVEListComponentsRepository, input []cvelistSyncResult) ([]cvelistSyncResult, error) {
	results := append([]cvelistSyncResult(nil), input...)
	ids := make([]string, 0, len(results))
	for _, item := range results {
		ids = append(ids, item.id)
	}
	sort.Strings(ids)
	err := repo.WithTransaction(ctx, func(tx repository.CVEListComponentsRepository) error {
		records, err := tx.ListRecordStates(ctx, ids, true)
		if err != nil {
			return err
		}
		eligible := cvelistEligibleIDs(records)
		existing, err := tx.ListComponentKeys(ctx, ids)
		if err != nil {
			return err
		}
		byID := make(map[string][]entity.VulnerabilityIntelligenceComponent)
		for _, item := range existing {
			byID[item.VulnerabilityID] = append(byID[item.VulnerabilityID], item)
		}
		var creates []entity.VulnerabilityIntelligenceComponent
		var deletes []int64
		var rejected []string
		for i := range results {
			item := &results[i]
			item.created, item.deleted = 0, 0
			if !eligible[item.id] {
				item.skipped = true
				continue
			}
			wanted := make(map[string]entity.VulnerabilityIntelligenceComponent)
			if item.snapshot.Rejected {
				rejected = append(rejected, item.id)
			} else {
				for _, component := range item.snapshot.Components {
					wanted[component.ComponentKey] = component
				}
			}
			for _, old := range byID[item.id] {
				if _, ok := wanted[old.ComponentKey]; ok {
					delete(wanted, old.ComponentKey)
				} else {
					deletes = append(deletes, old.ID)
					item.deleted++
				}
			}
			for _, component := range wanted {
				// A failed batch may have assigned IDs before rollback; retries must insert afresh.
				component.ID = 0
				creates = append(creates, component)
			}
			item.created = len(wanted)
		}
		if err := tx.MarkRejectedIDs(ctx, rejected); err != nil {
			return err
		}
		if err := tx.CreateComponents(ctx, creates); err != nil {
			return err
		}
		deleted, err := tx.DeleteComponentIDs(ctx, deletes)
		if err != nil {
			return err
		}
		if deleted != int64(len(deletes)) {
			return errors.New("组件删除数量不一致，已回滚本组同步")
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func cvelistEligibleIDs(records []entity.VulnerabilityIntelligenceRecord) map[string]bool {
	eligible := make(map[string]bool)
	for _, record := range records {
		if _, seen := eligible[record.VulnerabilityID]; !seen {
			eligible[record.VulnerabilityID] = true
		}
		if !cvelistEligible([]entity.VulnerabilityIntelligenceRecord{record}) {
			eligible[record.VulnerabilityID] = false
		}
	}
	return eligible
}

// runCvelistOperation reports waits while SQL runs; only its caller mutates the checkpoint.
func runCvelistOperation(ctx context.Context, reporter service.ProgressReporter, state *cvelistCheckpoint, phase, message string, operation func(context.Context) error) error {
	if reporter == nil {
		return operation(ctx)
	}
	started := time.Now()
	report := func() error {
		return reportProgress(ctx, reporter, state.ProgressCurrent, max(state.ProgressCurrent, state.ProgressTotal), phase,
			fmt.Sprintf("%s；%s；已等待 %.0f 秒；本轮累计已提交新增组件 %d", cvelistProgressSummary(state), message, time.Since(started).Seconds(), state.Stats.Created))
	}
	if err := report(); err != nil {
		return &cvelistProgressError{err}
	}
	opCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- operation(opCtx) }()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			cancel()
			<-done
			return ctx.Err()
		case <-ticker.C:
			if err := report(); err != nil {
				cancel()
				<-done
				return &cvelistProgressError{err}
			}
		}
	}
}

func recordCvelistResult(state *cvelistCheckpoint, item cvelistSyncResult) {
	state.ProgressCurrent++
	if item.skipped {
		delete(state.Failures, item.id)
		return
	}
	state.Stats.Processed++
	if item.err != nil {
		state.Failures[item.id] = item.err.Error()
		return
	}
	state.runSucceeded++
	delete(state.Failures, item.id)
	state.Stats.Created += item.created
	state.Stats.Deleted += item.deleted
	if item.created == 0 && item.deleted == 0 {
		state.Stats.Unchanged++
	}
	if item.snapshot.Rejected {
		state.Stats.Rejected++
	}
	state.Stats.EmptyProducts += item.snapshot.EmptyProducts
	state.Stats.NotAffected += item.snapshot.NotAffected
}
