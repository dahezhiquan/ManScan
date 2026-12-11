package service

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/model/entity"
)

const (
	monitorSampleInterval = 10 * time.Second
	monitorRetention      = 7 * 24 * time.Hour
)

// ErrMonitorHistoryParams identifies invalid history filters without exposing database errors.
var ErrMonitorHistoryParams = errors.New("监控历史参数无效")

func (s *monitorMetricService) capture(ctx context.Context) {
	snapshot, err := s.collect(ctx)
	if err != nil {
		s.logMonitorFailure("监控采样失败")
		return
	}
	s.latestMu.Lock()
	s.latest = snapshot
	s.latestMu.Unlock()
	options := s.sampler.options
	if options.History == nil {
		return
	}
	payload, err := json.Marshal(snapshot)
	if err == nil {
		writeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		err = options.History.Create(writeCtx, &entity.MonitorMetricSnapshot{
			InstanceID: options.InstanceID, CollectedAt: snapshot.CollectedAt, Payload: string(payload),
		})
	}
	if err != nil {
		// Do not queue failed samples in memory or log their payload/SQL.
		s.logMonitorFailure("监控快照写入失败，本轮历史未保存，将在下次采样时重试")
	}
}

func (s *monitorMetricService) logMonitorFailure(message string) {
	if s.sampler.options.Logger != nil {
		s.sampler.options.Logger.Error(message, "instance_id", s.sampler.options.InstanceID)
	}
}

func (s *monitorMetricService) runRetention(ctx context.Context) {
	if s.sampler.options.History == nil {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := s.pruneHistory(cleanupCtx, time.Now().UTC())
		cancel()
		if err != nil && ctx.Err() == nil {
			s.logMonitorFailure("监控过期历史清理失败，将在下轮清理时重试")
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *monitorMetricService) pruneHistory(ctx context.Context, now time.Time) error {
	// Bound each DELETE and the total work, including catch-up after extended downtime.
	for batch := 0; batch < 100; batch++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := s.sampler.options.History.DeleteBefore(ctx, now.Add(-monitorRetention), 1000)
		if err != nil {
			return err
		}
		if n < 1000 {
			return nil
		}
	}
	return nil
}

// History reads only this instance's retained samples; readers never trigger sampling or writes.
func (s *monitorMetricService) History(ctx context.Context, query dto.MonitorHistoryQuery) (*dto.MonitorHistoryResponse, error) {
	now := time.Now().UTC()
	start, end := now.Add(-monitorRetention), now
	var err error
	if query.StartTime != "" {
		start, err = time.Parse(time.RFC3339Nano, query.StartTime)
		if err != nil || len(query.StartTime) > 40 {
			return nil, ErrMonitorHistoryParams
		}
	}
	if query.EndTime != "" {
		end, err = time.Parse(time.RFC3339Nano, query.EndTime)
		if err != nil || len(query.EndTime) > 40 {
			return nil, ErrMonitorHistoryParams
		}
	}
	if !start.Before(end) || query.Limit < 0 || query.Limit > 100 {
		return nil, ErrMonitorHistoryParams
	}
	var beforeID uint64
	if query.Cursor != "" {
		beforeID, err = strconv.ParseUint(query.Cursor, 10, 64)
		if err != nil || beforeID == 0 || len(query.Cursor) > 20 {
			return nil, ErrMonitorHistoryParams
		}
	}
	if query.Limit == 0 {
		query.Limit = 60
	}
	if s.sampler == nil || s.sampler.options.History == nil {
		return nil, errors.New("监控历史暂不可用")
	}
	options := s.sampler.options
	result := &dto.MonitorHistoryResponse{InstanceID: options.InstanceID, Items: []json.RawMessage{}}
	// Enforce retention on reads even when cleanup has failed or the service was offline.
	if start.Before(now.Add(-monitorRetention)) {
		start = now.Add(-monitorRetention)
	}
	if end.After(now) {
		end = now
	}
	if !start.Before(end) {
		return result, nil
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := options.History.List(readCtx, options.InstanceID, start, end, beforeID, query.Limit+1)
	if err != nil {
		return nil, errors.New("监控历史读取失败")
	}
	if len(rows) > query.Limit {
		rows = rows[:query.Limit]
		result.NextCursor = strconv.FormatUint(rows[len(rows)-1].ID, 10)
	}
	for _, row := range rows {
		if !json.Valid([]byte(row.Payload)) {
			return nil, errors.New("监控历史数据不可用")
		}
		result.Items = append(result.Items, json.RawMessage(row.Payload))
	}
	return result, nil
}
