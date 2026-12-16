package repository

import (
	"path/filepath"
	"testing"

	"ManScan/server/internal/model/entity"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestMigrateAndPersistBlockResolvedIPs(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "tasks.db")), &gorm.Config{})
	require.NoError(t, err)
	conn, err := db.DB()
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, db.Exec("CREATE TABLE manscan_scan_tasks (id INTEGER PRIMARY KEY)").Error)
	require.NoError(t, db.Exec("INSERT INTO manscan_scan_tasks (id) VALUES (1)").Error)
	require.NoError(t, MigrateScanTaskResolvedIPPolicy(t.Context(), db))
	require.NoError(t, MigrateScanTaskResolvedIPPolicy(t.Context(), db))
	var task entity.ScanTask
	require.NoError(t, db.First(&task, 1).Error)
	require.False(t, task.BlockResolvedIPs)
	for _, value := range []bool{true, false} {
		require.NoError(t, db.Model(&entity.ScanTask{}).Where("id = ?", 1).Update("block_resolved_ips", value).Error)
		require.NoError(t, db.First(&task, 1).Error)
		require.Equal(t, value, task.BlockResolvedIPs)
	}
}
