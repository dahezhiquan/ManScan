package repository

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ManScan/server/internal/model/entity"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newInactiveHTTPPortTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "ports.db")), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sqlDB.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := db.AutoMigrate(&entity.AssetHostPort{}); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestMarkHTTPPortsInactiveBatchesExactEndpoints(t *testing.T) {
	t.Parallel()
	db := newInactiveHTTPPortTestDB(t)
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	last := first.Add(time.Hour)
	httpName, sshName := "HtTp", "ssh"
	var ports []entity.AssetHostPort
	var observations []AssetHostPortObservation
	for i := 0; i < 1001; i++ {
		ip := "192.0.2.1"
		if i%2 != 0 {
			ip = "192.0.2.2"
		}
		port := entity.AssetHostPort{
			IPAddress: ip, PortNumber: uint(10000 + i), PortProtocol: "tcp",
			PortCreatedAt: first, LastAliveAt: &last, IsAlive: true,
		}
		if i%2 == 0 {
			port.ServiceName = &httpName
		} else {
			port.AppName = &httpName
		}
		ports = append(ports, port)
		// Different service observations for one endpoint must share a single update key.
		observations = append(observations,
			AssetHostPortObservation{IPAddress: " " + ip + " ", PortNumber: port.PortNumber, ServiceName: "http"},
			AssetHostPortObservation{IPAddress: ip, PortNumber: port.PortNumber, ServiceName: "nginx"},
		)
	}
	ports = append(ports,
		entity.AssetHostPort{IPAddress: "192.0.2.2", PortNumber: 10000, ServiceName: &httpName, IsAlive: true},
		entity.AssetHostPort{IPAddress: "192.0.2.1", PortNumber: 10000, ServiceName: &sshName, IsAlive: true},
		entity.AssetHostPort{IPAddress: "192.0.2.3", PortNumber: 10000, ServiceName: &httpName, IsAlive: true},
	)
	if err := db.CreateInBatches(&ports, 100).Error; err != nil {
		t.Fatal(err)
	}
	observations = append(observations,
		AssetHostPortObservation{IPAddress: "192.0.2.4", PortNumber: 80},
		AssetHostPortObservation{IPAddress: " ", PortNumber: 80},
		AssetHostPortObservation{IPAddress: "192.0.2.1"},
	)
	updates := 0
	if err := db.Callback().Update().Before("gorm:update").Register("test:count_updates", func(tx *gorm.DB) {
		updates++
	}); err != nil {
		t.Fatal(err)
	}
	repo := NewAssetHostPortRepository(db)
	if err := repo.MarkHTTPPortsInactive(context.Background(), observations); err != nil {
		t.Fatal(err)
	}
	if updates != 3 {
		t.Fatalf("UPDATE count = %d, want 3 for 1002 unique endpoints", updates)
	}
	var got []entity.AssetHostPort
	if err := db.Order("id").Find(&got).Error; err != nil {
		t.Fatal(err)
	}
	if len(got) != len(ports) {
		t.Fatalf("row count = %d, want %d (no missing endpoint insert)", len(got), len(ports))
	}
	for i, port := range got {
		if port.IsAlive != (i >= 1001) {
			t.Fatalf("row %d alive = %v, want %v", i, port.IsAlive, i >= 1001)
		}
		if i < 1001 && (!port.PortCreatedAt.Equal(first) || port.LastAliveAt == nil || !port.LastAliveAt.Equal(last)) {
			t.Fatalf("row %d observation times changed", i)
		}
	}
	if err := repo.MarkHTTPPortsInactive(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if err := repo.MarkHTTPPortsInactive(context.Background(), []AssetHostPortObservation{{IPAddress: " "}, {PortNumber: 80}}); err != nil {
		t.Fatal(err)
	}
	if updates != 3 {
		t.Fatalf("empty/invalid input executed updates: %d", updates)
	}
}

func TestMarkHTTPPortsInactiveStopsOnError(t *testing.T) {
	t.Parallel()
	for _, canceled := range []bool{false, true} {
		name := "database_error"
		if canceled {
			name = "canceled_context"
		}
		t.Run(name, func(t *testing.T) {
			db := newInactiveHTTPPortTestDB(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var observations []AssetHostPortObservation
			for i := 0; i < 1001; i++ {
				observations = append(observations, AssetHostPortObservation{IPAddress: "192.0.2.1", PortNumber: uint(10000 + i)})
			}
			wantErr := errors.New("test database update failed")
			updates := 0
			if err := db.Callback().Update().Before("gorm:update").Register("test:fail_update", func(tx *gorm.DB) {
				updates++
				if updates == 2 {
					if canceled {
						cancel()
					} else {
						_ = tx.AddError(wantErr)
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			if canceled {
				wantErr = context.Canceled
			}
			err := NewAssetHostPortRepository(db).MarkHTTPPortsInactive(ctx, observations)
			// GORM may append a rollback error when cancellation races transaction cleanup.
			matchesCancellation := canceled && errors.Is(ctx.Err(), context.Canceled) && err != nil && strings.Contains(err.Error(), context.Canceled.Error())
			if !errors.Is(err, wantErr) && !matchesCancellation {
				t.Fatalf("error = %v, want %v", err, wantErr)
			}
			if updates != 2 {
				t.Fatalf("UPDATE attempts = %d, want stop at second batch", updates)
			}
		})
	}
}
