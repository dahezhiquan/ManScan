package repository

import (
	"context"
	"fmt"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
)

func TestScanReportFindingsFilterTaskStatusAndDoNotMultiply(t *testing.T) {
	db := openVulnerabilityRepositoryTestDB(t)
	if err := db.AutoMigrate(&entity.AssetHost{}); err != nil {
		t.Fatal(err)
	}
	endpoint, host, title, osType := "app.example.test:443", "192.0.2.11", "示例站点", "ExampleOS"
	for i := 0; i < 2; i++ {
		if err := db.Create(&entity.AssetDomain{Domain: endpoint, Title: &title}).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&entity.AssetHost{IPAddress: host, OSType: &osType}).Error; err != nil {
			t.Fatal(err)
		}
	}
	statuses := []string{"confirmed", "fixed", "false_positive", " FIXED ", "False_Positive", "ignored", "recurred", "unreviewed", "ticketed", "risk_ignored", ""}
	for i, status := range statuses {
		v := testVulnerability(fmt.Sprintf("template-%d", i), "high", endpoint, time.Now())
		v.Status, v.AssetHost = status, &host
		if err := db.Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, taskID := range []string{"2", "11", "1 OR 1=1"} {
		v := testVulnerability("other-"+taskID, "critical", endpoint, time.Now())
		v.LatestScanTaskID = taskID
		if err := db.Create(v).Error; err != nil {
			t.Fatal(err)
		}
	}
	items, err := NewScanTaskRepository(db).ListReportFindings(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 7 {
		t.Fatalf("got %d findings, want 7", len(items))
	}
	for _, item := range items {
		if item.LatestScanTaskID != "1" || item.AssetTitle != title || item.AssetOS != osType {
			t.Fatalf("incorrect joined finding: %+v", item)
		}
	}
	// Missing asset metadata must not remove an otherwise eligible finding.
	v := testVulnerability("unregistered", "medium", "unregistered.example.test:8443", time.Now())
	if err := db.Create(v).Error; err != nil {
		t.Fatal(err)
	}
	items, err = NewScanTaskRepository(db).ListReportFindings(context.Background(), 1)
	if err != nil || len(items) != 8 {
		t.Fatalf("got %d findings, err %v", len(items), err)
	}
	if err := db.Model(v).Update("latest_scan_task_id", "2").Error; err != nil {
		t.Fatal(err)
	}
	items, err = NewScanTaskRepository(db).ListReportFindings(context.Background(), 1)
	if err != nil || len(items) != 7 {
		t.Fatalf("later scan must remove finding from old task: count %d, err %v", len(items), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewScanTaskRepository(db).ListReportFindings(ctx, 1); err == nil {
		t.Fatal("canceled query succeeded")
	}
}
