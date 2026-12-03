CREATE TABLE IF NOT EXISTS `manscan_scan_task_port_scan` (
    `task_id` BIGINT NOT NULL COMMENT '关联 manscan_scan_tasks.id，一任务一份配置',
    `enabled` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '是否启用端口扫描',
    `config_json` JSON NOT NULL COMMENT '规范化后的 port_scan 配置，独立于主任务表',
    PRIMARY KEY (`task_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  COMMENT='ManScan任务端口扫描配置';