package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
)

type archiveJobStub struct {
	started  chan entity.ScheduledJob
	finished chan struct{}
	uploaded int64
}

func (h *archiveJobStub) Type() string { return "test.archive" }
func (h *archiveJobStub) Validate(raw json.RawMessage) error {
	if !json.Valid(raw) {
		return errors.New("invalid config")
	}
	return nil
}
func (h *archiveJobStub) Execute(_ context.Context, job entity.ScheduledJob, _ entity.ScheduledJobRun, _ ProgressReporter) error {
	defer close(h.finished)
	h.started <- job
	return nil
}
func (h *archiveJobStub) UploadArchive(_ context.Context, id int64, r io.Reader) (*dto.ScheduledJobArchive, error) {
	h.uploaded = id
	_, err := io.Copy(io.Discard, r)
	return &dto.ScheduledJobArchive{FileName: "cvelist.zip"}, err
}

func TestScheduledJobArchiveRoutingAndExecutionOverride(t *testing.T) {
	jobs := &nextRunJobRepository{job: entity.ScheduledJob{ID: 1, JobType: "test.archive", ConfigJSON: `{"source":"remote"}`}}
	runs := &cancellableRunRepository{done: make(chan struct{})}
	h := &archiveJobStub{started: make(chan entity.ScheduledJob, 1), finished: make(chan struct{})}
	registry := NewJobHandlerRegistry()
	if err := registry.Register(h); err != nil {
		t.Fatal(err)
	}
	manager := NewSchedulerManager(jobs, runs, registry, nil)
	svc := NewScheduledJobService(jobs, runs, manager, registry, t.TempDir())
	if _, err := svc.UploadArchive(context.Background(), 1, strings.NewReader("zip bytes")); err != nil || h.uploaded != 1 {
		t.Fatal("upload routing failed", err)
	}
	if _, err := svc.TriggerWithConfig(context.Background(), 1, "invalid"); !errors.Is(err, ErrInvalidScheduledJob) {
		t.Fatal("invalid config accepted", err)
	}
	config := `{"source":"local"}`
	if _, err := svc.TriggerWithConfig(context.Background(), 1, config); err != nil {
		t.Fatal(err)
	}
	select {
	case job := <-h.started:
		if job.ConfigJSON != config {
			t.Fatal("override not applied")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("execution not started")
	}
	<-h.finished
	current, err := jobs.FindByID(context.Background(), 1)
	if err != nil || current.ConfigJSON != `{"source":"remote"}` {
		t.Fatal("persistent configuration changed", err)
	}
}

func TestScheduledJobArchiveUnsupportedTask(t *testing.T) {
	jobs := &nextRunJobRepository{job: entity.ScheduledJob{ID: 1, JobType: "test.blocking", ConfigJSON: `{}`}}
	registry := NewJobHandlerRegistry()
	if err := registry.Register(&blockingScheduledJobHandler{}); err != nil {
		t.Fatal(err)
	}
	manager := NewSchedulerManager(jobs, &cancellableRunRepository{}, registry, nil)
	svc := NewScheduledJobService(jobs, nil, manager, registry, t.TempDir())
	if _, err := svc.UploadArchive(context.Background(), 1, strings.NewReader("zip")); !errors.Is(err, ErrInvalidScheduledJob) {
		t.Fatal(err)
	}
	if _, err := svc.TriggerWithConfig(context.Background(), 1, `{}`); !errors.Is(err, ErrInvalidScheduledJob) {
		t.Fatal(err)
	}
}
