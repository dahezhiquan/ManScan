package repository

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestPortScanRepositoryAtomicConfiguration(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ports.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}, &entity.ScanTask{}, &entity.ScanTaskResult{}); err != nil {
		t.Fatal(err)
	}
	repo := NewScanTaskRepository(db)
	task := &entity.ScanTask{TaskNo: "port-config", PortScan: &entity.ScanTaskPortScan{Enabled: true, ConfigJSON: `{"enabled":true,"port_mode":"top1000"}`}}
	if err := repo.Create(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	stored, err := repo.FindByID(context.Background(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.PortScan == nil || stored.PortScan.TaskID != task.ID || stored.PortScan.ConfigJSON != task.PortScan.ConfigJSON {
		t.Fatalf("configuration=%+v", stored.PortScan)
	}
	if _, err := repo.Delete(context.Background(), []int64{task.ID}); err != nil {
		t.Fatal(err)
	}
	var count int64
	if err := db.Model(&entity.ScanTaskPortScan{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("orphan configuration")
	}
	if err := db.Migrator().DropTable(&entity.ScanTaskPortScan{}); err != nil {
		t.Fatal(err)
	}
	if err := repo.Create(context.Background(), &entity.ScanTask{TaskNo: "rollback", PortScan: &entity.ScanTaskPortScan{ConfigJSON: "{}"}}); err == nil {
		t.Fatal("missing table accepted")
	}
	if err := db.Model(&entity.ScanTask{}).Where("task_no = ?", "rollback").Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("main task not rolled back")
	}
}

func TestPortScanPassivePreservesLiveness(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "passive.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&entity.AssetHost{}, &entity.AssetHostPort{}); err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{"CREATE UNIQUE INDEX host_ip ON manscan_asset_host(ip_address)", "CREATE UNIQUE INDEX host_port ON manscan_asset_host_port(ip_address,port_protocol,port_number,service_name)"} {
		if err := db.Exec(sql).Error; err != nil {
			t.Fatal(err)
		}
	}
	repo := NewAssetHostPortRepository(db)
	now := time.Now().UTC().Truncate(time.Second)
	host := entity.AssetHost{IPAddress: "192.0.2.1", IsAlive: true, LastAliveAt: &now, ScanCreatedAt: now}
	if err := db.Create(&host).Error; err != nil {
		t.Fatal(err)
	}
	o := AssetHostPortObservation{IPAddress: "192.0.2.1", PortProtocol: "tcp", PortNumber: 443, IsAlive: true}
	if err := repo.SyncObservations(context.Background(), []AssetHostPortObservation{o}, now); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordPassiveObservations(context.Background(), []AssetHostPortObservation{o, {IPAddress: "192.0.2.2", PortProtocol: "tcp", PortNumber: 8443}}, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var ports []entity.AssetHostPort
	if err := db.Order("ip_address").Find(&ports).Error; err != nil {
		t.Fatal(err)
	}
	if len(ports) != 2 || !ports[0].IsAlive || ports[0].LastAliveAt == nil || !ports[0].LastAliveAt.Equal(now) || ports[1].IsAlive || ports[1].LastAliveAt != nil {
		t.Fatalf("passive changed liveness: %+v", ports)
	}
}
