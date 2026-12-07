package service

import (
	"context"
	"net"
	"strconv"
	"testing"

	"ManScan/server/internal/model/dto"
	"ManScan/server/internal/pkg/portscan"
	"ManScan/server/internal/pkg/scanruntime"
)

func TestPortStatsCacheAndRestartDoNotDoubleCount(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	dir := t.TempDir()
	state, err := scanruntime.NewState(1, "ports", "ports", 1, dir)
	if err != nil {
		t.Fatal(err)
	}
	svc := &scanTaskService{portScanner: portscan.NewScanner()}
	request := dto.CreateScanTaskRequest{PortScan: &dto.PortScanConfig{Enabled: true, PortMode: "custom", Ports: strconv.Itoa(listener.Addr().(*net.TCPAddr).Port), Retries: new(1), WarmUpSeconds: new(1)}}
	for i := 0; i < 3; i++ {
		if i == 2 {
			state.Close()
			state, err = scanruntime.NewState(1, "ports", "ports", 1, dir)
			if err != nil {
				t.Fatal(err)
			}
		}
		runtime := newScanTaskRuntime(state)
		got, err := svc.scanPortsBeforeTask(context.Background(), request, []string{"127.0.0.1"}, runtime)
		if err != nil || len(got) != 1 {
			t.Fatalf("targets=%v error=%v", got, err)
		}
		p := state.SnapshotProgress()
		summary := state.SnapshotResultSummary()
		if p.Requests != 1 || p.ProgressStage != "preflight" || summary.TotalRequests != 1 {
			t.Fatalf("iteration=%d progress=%+v summary=%+v", i, p, summary)
		}
	}
	defer state.Close()
	scanruntime.HandleStatsJSONLine(`{"requests":"2","actual_requests":"2","total":"10","total_known":"1"}`, state)
	p := state.SnapshotProgress()
	if p.TotalRequests != 11 || p.Requests != 3 {
		t.Fatalf("main scanner discarded or duplicated port counts: %+v", p)
	}
}
