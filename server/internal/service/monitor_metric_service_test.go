package service

import (
	"context"
	"errors"
	"testing"

	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

func TestMonitorMetricCapacityAndPartialFailure(t *testing.T) {
	for _, test := range []struct {
		name                 string
		memoryFail, diskFail bool
	}{
		{"both available", false, false}, {"memory failure", true, false},
		{"disk failure", false, true}, {"all failed", true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			svc := &monitorMetricService{storagePath: "/example/data",
				memory: func(context.Context) (*mem.VirtualMemoryStat, error) {
					if test.memoryFail {
						return nil, errors.New("private collector detail")
					}
					return &mem.VirtualMemoryStat{Total: 1000, Available: 700, Used: 900}, nil
				},
				storage: func(_ context.Context, path string) (*disk.UsageStat, error) {
					if path != "/example/data" {
						t.Fatal("unexpected storage path")
					}
					if test.diskFail {
						return nil, errors.New("private collector detail")
					}
					// 100 字节保留空间，不应被计为 used 或 available。
					return &disk.UsageStat{Total: 1000, Used: 600, Free: 300}, nil
				},
			}
			result, err := svc.List(context.Background())
			if test.memoryFail && test.diskFail {
				if err == nil || result != nil {
					t.Fatal("all failed must return error")
				}
				return
			}
			if err != nil || len(result.Items) != 2 || result.CollectedAt.IsZero() {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			for i, failed := range []bool{test.memoryFail, test.diskFail} {
				item := result.Items[i]
				if failed {
					if item.Status != "unavailable" || item.Total != nil || item.Used != nil || item.Available != nil || item.UsedPercent != nil {
						t.Fatalf("failed metric=%+v", item)
					}
				} else {
					wantUsed := []uint64{300, 600}[i]
					if item.Status != "ok" || *item.Total != 1000 || *item.Used != wantUsed || *item.UsedPercent != float64(wantUsed)/10 {
						t.Fatalf("invalid capacity=%+v", item)
					}
				}
			}
		})
	}
}

func TestMonitorMetricInvalidCapacityAndCancellation(t *testing.T) {
	for _, capacity := range [][3]uint64{{0, 0, 0}, {10, 11, 0}, {10, 0, 11}, {10, 6, 5}} {
		svc := &monitorMetricService{storagePath: "/example/data",
			memory: func(context.Context) (*mem.VirtualMemoryStat, error) { return nil, nil },
			storage: func(context.Context, string) (*disk.UsageStat, error) {
				return &disk.UsageStat{Total: capacity[0], Used: capacity[1], Free: capacity[2]}, nil
			},
		}
		if _, err := svc.List(context.Background()); err == nil {
			t.Fatal("invalid capacity accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (&monitorMetricService{}).List(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}

func TestMonitorMetricLocalCollection(t *testing.T) {
	result, err := NewMonitorMetricService(t.TempDir()).List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Items) != 9 {
		t.Fatal("missing metrics")
	}
	for _, item := range result.Items[:2] {
		if item.Status != "ok" || item.Total == nil || *item.Total == 0 || item.UsedPercent == nil {
			t.Fatalf("metric %s could not be collected", item.Key)
		}
	}
}
