package scanruntime

import (
	"encoding/json"
	"testing"
	"time"
)

func progressJSON(t *testing.T, s *State) map[string]interface{} {
	t.Helper()
	data, err := json.Marshal(s.SnapshotProgress())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	return fields
}

func TestPortStagePercentAndDeferredTotal(t *testing.T) {
	s := &State{}
	s.AddPortScanStats(6, 6, 6, "host_discovery", 6, 6, false)
	fields := progressJSON(t, s)
	if fields["total_requests"] != nil || fields["percent"] != nil || fields["requests"] != float64(6) {
		t.Fatalf("discovery=%v", fields)
	}
	s.AddPortScanStats(4, 3, 4, "port_scan", 8, 4, false)
	fields = progressJSON(t, s)
	if fields["total_requests"] != nil || fields["percent"] != float64(50) || fields["progress_stage"] != "port_scan" || fields["port_scan_total_requests"] != float64(8) {
		t.Fatalf("ports=%v", fields)
	}
	s.EndPortScan()
	if fields = progressJSON(t, s); fields["percent"] != nil || fields["total_requests"] != nil {
		t.Fatalf("preflight=%v", fields)
	}
	if _, present := fields["percent"]; !present {
		t.Fatal("SSE merge would retain the previous port percentage")
	}
	if total, present := fields["port_scan_total_requests"]; !present || total != nil {
		t.Fatalf("SSE merge would retain the previous port estimate: %v", fields)
	}
	HandleStatsJSONLine(`{"requests":"2","actual_requests":"1","total":"100","total_known":"0"}`, s)
	if fields = progressJSON(t, s); fields["total_requests"] != nil || fields["percent"] != nil {
		t.Fatalf("mapping=%v", fields)
	}
	HandleStatsJSONLine(`{"requests":"12","actual_requests":"5","total":"100","pre_cluster_total":"120","total_known":"1"}`, s)
	p := s.SnapshotProgress()
	if p.PortScanTotalRequests != nil {
		t.Fatalf("port estimate remains in main scan: %+v", p)
	}
	if p.TotalRequests != 110 || p.PreClusterTotalRequests != 130 || p.Requests != 14 || p.Percent != 20 || p.ProgressStage != "main_scan" {
		t.Fatalf("main=%+v", p)
	}
}

func TestPortStatsPauseKeepsTaskEstimateHidden(t *testing.T) {
	s := &State{}
	s.AddPortScanStats(4, 4, 4, "port_scan", 10, 4, false)
	s.MarkFinished("paused", time.Now(), "暂停")
	fields := progressJSON(t, s)
	if fields["total_requests"] != nil || fields["percent"] != float64(40) || fields["port_scan_total_requests"] != float64(10) {
		t.Fatalf("paused=%v", fields)
	}
}

func TestPortStatsPersistWithoutMainScanner(t *testing.T) {
	dir := t.TempDir()
	s, err := NewState(1, "ports", "ports", 1, dir)
	if err != nil {
		t.Fatal(err)
	}
	s.AddPortScanStats(8, 5, 8, "port_scan", 8, 8, true)
	s.Close()
	s, err = NewState(1, "ports", "ports", 1, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p := s.SnapshotProgress(); p.PortScanTotalRequests == nil || *p.PortScanTotalRequests != 8 {
		t.Fatalf("restored port estimate=%+v", p)
	}
	s.EndPortScan()
	summary := s.SnapshotResultSummary()
	if summary.TotalRequests != 8 || summary.RealRequests != 5 {
		t.Fatalf("summary=%+v", summary)
	}
	s.MarkFinished("success", time.Now(), "无可用目标")
	p := s.SnapshotProgress()
	if p.TotalRequests != 8 || p.Requests != 5 || p.Percent != 100 {
		t.Fatalf("finished=%+v", p)
	}
}

func TestPortEstimatePublishesKnownZero(t *testing.T) {
	s := &State{}
	s.AddPortScanStats(0, 0, 0, "port_scan", 0, 0, false)
	fields := progressJSON(t, s)
	if fields["port_scan_total_requests"] != float64(0) || fields["total_requests"] != nil {
		t.Fatalf("zero estimate=%v", fields)
	}
}
