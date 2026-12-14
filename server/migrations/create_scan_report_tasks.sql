CREATE TABLE IF NOT EXISTS manscan_scan_report_tasks (
    id CHAR(32) NOT NULL,
    scan_task_id BIGINT NOT NULL,
    task_name TEXT NOT NULL,
    status VARCHAR(16) NOT NULL,
    created_at DATETIME(3) NOT NULL,
    finished_at DATETIME(3) NULL,
    download_url VARCHAR(256) NOT NULL DEFAULT '',
    output_file_name VARCHAR(64) NOT NULL DEFAULT '',
    error_message VARCHAR(256) NOT NULL DEFAULT '',
    lease_token CHAR(32) NOT NULL DEFAULT '',
    lease_until DATETIME(3) NULL,
    PRIMARY KEY (id),
    KEY idx_manscan_scan_report_tasks_scan_task_id (scan_task_id),
    KEY idx_manscan_scan_report_tasks_status (status),
    KEY idx_manscan_scan_report_tasks_created_at (created_at),
    KEY idx_manscan_scan_report_tasks_lease_until (lease_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
