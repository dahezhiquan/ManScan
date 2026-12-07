package scanruntime

import "time"

// AddPortScanStats accumulates external work while keeping the task estimate
// hidden. The percent during port_scan describes only that stage.
func (s *State) AddPortScanStats(totalDelta, requestDelta, completedDelta int64, stage string, stageTotal, stageCompleted int64, finished bool) {
	if s == nil {
		return
	}
	s.UpdateProgress(func(p *TaskProgressSnapshot) {
		s.externalRequestTotal += max(totalDelta, 0)
		s.externalPreClusterRequestTotal += max(totalDelta, 0)
		s.completedRequests += max(completedDelta, 0)
		p.Requests += max(requestDelta, 0)
		p.ProgressStage = stage
		p.PortScanTotalRequests = nil
		p.ProgressStatus = "calculating"
		p.Percent = 0
		if stage == "port_scan" {
			total := max(stageTotal, 0)
			p.PortScanTotalRequests = &total
			if stageTotal > 0 {
				p.Percent = min(99, float64(max(stageCompleted, 0))/float64(stageTotal)*100)
			}
			if finished {
				p.Percent = 100
			}
			p.LastMessage = "端口识别进度更新"
		} else {
			p.LastMessage = "主机发现请求统计更新"
		}
		p.LastUpdatedAt = time.Now()
	})
}

// EndPortScan clears the stage percentage before preflight/main-scan estimates
// are available. Completed checkpoints are already included in persisted stats.
func (s *State) EndPortScan() {
	if s == nil {
		return
	}
	s.UpdateProgress(func(p *TaskProgressSnapshot) {
		p.ProgressStage = "preflight"
		p.PortScanTotalRequests = nil
		p.ProgressStatus = "calculating"
		p.Percent = 0
		p.LastUpdatedAt = time.Now()
	})
}
