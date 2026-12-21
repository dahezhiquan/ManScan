package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"ManScan/server/config"
	"ManScan/server/internal/api"
	"ManScan/server/internal/handler"
	"ManScan/server/internal/model/entity"
	authpkg "ManScan/server/internal/pkg/auth"
	"ManScan/server/internal/pkg/logx"
	"ManScan/server/internal/pkg/monitoring"
	"ManScan/server/internal/pkg/portscan"
	"ManScan/server/internal/pkg/secretbox"
	"ManScan/server/internal/repository"
	"ManScan/server/internal/service"
	jobhandlers "ManScan/server/internal/service/job_handlers"

	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

func Run() error {
	startedAt := time.Now()
	dependencyMetrics := monitoring.NewDependencies()
	cfg, err := config.Load()
	if err != nil {
		return err
	}

	logger := logx.New()

	db, err := gorm.Open(mysql.Open(cfg.MySQL.DSN()), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		return fmt.Errorf("连接数据库失败: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return fmt.Errorf("获取数据库连接池失败: %w", err)
	}
	sqlDB.SetMaxOpenConns(50)
	sqlDB.SetMaxIdleConns(10)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	defer func() {
		if closeErr := sqlDB.Close(); closeErr != nil {
			logger.Error("关闭数据库连接池失败", "error", closeErr)
		}
	}()

	templateRepository := repository.NewTemplateRepository(cfg.TemplateDir)
	templateService := service.NewTemplateService(templateRepository)

	if err := db.AutoMigrate(&entity.ScanTaskPortScan{}); err != nil {
		return fmt.Errorf("初始化端口扫描配置表失败: %w", err)
	}
	if err := repository.MigrateScanTaskResolvedIPPolicy(context.Background(), db); err != nil {
		return fmt.Errorf("初始化域名解析 IP 禁扫配置失败: %w", err)
	}
	scanTaskRepository := repository.NewScanTaskRepository(db)
	vulnerabilityRepository := repository.NewVulnerabilityRepository(db)
	ignoreRules := repository.NewVulnerabilityIgnoreRuleRepository(db)
	ignoreCtx, cancelIgnore := context.WithTimeout(context.Background(), 15*time.Second)
	ignoreErr := ignoreRules.Migrate(ignoreCtx)
	cancelIgnore()
	if ignoreErr != nil {
		return fmt.Errorf("初始化可忽略漏洞规则表失败: %w", ignoreErr)
	}
	assetDomainRepository := repository.NewAssetDomainRepository(db)
	assetDomainScreenshotRepository := repository.NewAssetDomainScreenshotRepository(db)
	screenshotMigrationCtx, cancelScreenshotMigration := context.WithTimeout(context.Background(), 15*time.Second)
	screenshotMigrationErr := assetDomainScreenshotRepository.Migrate(screenshotMigrationCtx)
	cancelScreenshotMigration()
	if screenshotMigrationErr != nil {
		return fmt.Errorf("初始化截图表失败: %w", screenshotMigrationErr)
	}
	assetHostRepository := repository.NewAssetHostRepository(db)
	assetHostPortRepository := repository.NewAssetHostPortRepository(db)
	assetConfigCenterRepository := repository.NewAssetConfigCenterRepository(db)
	thirdPartyAPIKeyRepository := repository.NewThirdPartyAPIKeyRepository(db)
	userSettingRepository := repository.NewUserSettingRepository(db)
	docDocumentService := service.NewDocDocumentService(repository.NewDocDocumentRepository(db))
	userRepository := repository.NewUserRepository(db)
	userSessionRepository := repository.NewUserSessionRepository(db)
	authChallengeRepository := repository.NewAuthChallengeRepository(db)
	tokenManager := authpkg.NewJWTManager(cfg.Auth.JWTSecret, "manscan-server")
	vulnerabilityService := service.NewVulnerabilityService(vulnerabilityRepository)
	assetDomainService := service.NewAssetDomainService(assetDomainRepository, assetDomainScreenshotRepository)
	assetHostService := service.NewAssetHostService(assetHostRepository)
	assetConfigCenterService := service.NewAssetConfigCenterService(assetConfigCenterRepository)
	apiKeyBox, err := secretbox.New(cfg.Auth.APIKeyEncryptionKey)
	if err != nil {
		return fmt.Errorf("初始化第三方 API Key 加密器失败: %w", err)
	}
	thirdPartyAPIKeyService := service.NewThirdPartyAPIKeyService(thirdPartyAPIKeyRepository, apiKeyBox)
	vulnerabilityIntelligenceRepository := repository.NewVulnerabilityIntelligenceRepository(db)
	vulnerabilityIntelligenceService := service.NewVulnerabilityIntelligenceService(vulnerabilityIntelligenceRepository)
	scheduledJobRepository := repository.NewScheduledJobRepository(db)
	scheduledJobRunRepository := repository.NewScheduledJobRunRepository(db)
	apiKeyRateLimiter := service.NewAPIKeyRateLimiter(thirdPartyAPIKeyService)
	jobHandlerRegistry := service.NewJobHandlerRegistry()
	if err := jobHandlerRegistry.Register(jobhandlers.NewCVEListComponentsHandler(cfg.RootDir, repository.NewCVEListComponentsRepository(db), thirdPartyAPIKeyService, apiKeyRateLimiter)); err != nil {
		return fmt.Errorf("注册 CVE 组件同步任务失败: %w", err)
	}
	eipSyncRepository := repository.NewAssetConfigCenterSyncRepository(db)
	if err := jobHandlerRegistry.Register(jobhandlers.NewEIPSyncHandler(cfg.EIP.PlatformURL, eipSyncRepository, thirdPartyAPIKeyService, apiKeyRateLimiter)); err != nil {
		return fmt.Errorf("注册 EIP 禁扫同步定时任务处理器失败: %w", err)
	}
	vulnerabilityAlerts := service.NewVulnerabilityAlertService(vulnerabilityIntelligenceRepository,
		repository.NewVulnerabilityAlertRepository(cfg.RootDir), thirdPartyAPIKeyService, apiKeyRateLimiter, dependencyMetrics)
	if err := jobHandlerRegistry.Register(jobhandlers.NewCVEFileNamesHandler(cfg.RootDir, thirdPartyAPIKeyService, apiKeyRateLimiter)); err != nil {
		return fmt.Errorf("注册 CVE 文件名定时任务处理器失败: %w", err)
	}
	vulnxUpdateHandler := jobhandlers.NewVulnxVulnerabilityUpdateHandler(cfg.RootDir, scheduledJobRepository, thirdPartyAPIKeyService, apiKeyRateLimiter, vulnerabilityAlerts)
	if err := jobHandlerRegistry.Register(vulnxUpdateHandler); err != nil {
		return fmt.Errorf("注册 VulnX 漏洞更新定时任务处理器失败: %w", err)
	}
	aliyunUpdateHandler := jobhandlers.NewAliyunAVDUpdateHandler(cfg.RootDir, vulnerabilityAlerts)
	if err := jobHandlerRegistry.Register(aliyunUpdateHandler); err != nil {
		return fmt.Errorf("注册阿里云 AVD 定时任务处理器失败: %w", err)
	}
	chaitinUpdateHandler := jobhandlers.NewChaitinVulnerabilityUpdateHandler(vulnerabilityAlerts)
	if err := jobHandlerRegistry.Register(chaitinUpdateHandler); err != nil {
		return fmt.Errorf("注册长亭漏洞定时任务处理器失败: %w", err)
	}
	if err := jobHandlerRegistry.Register(jobhandlers.NewVulnerabilityIncrementalHandler(cfg.RootDir, scheduledJobRepository, chaitinUpdateHandler, aliyunUpdateHandler, vulnxUpdateHandler, vulnerabilityAlerts)); err != nil {
		return fmt.Errorf("注册漏洞情报增量更新定时任务处理器失败: %w", err)
	}
	schedulerManager := service.NewSchedulerManager(scheduledJobRepository, scheduledJobRunRepository, jobHandlerRegistry, logger)
	scheduledJobService := service.NewScheduledJobService(scheduledJobRepository, scheduledJobRunRepository, schedulerManager, jobHandlerRegistry, cfg.RootDir)
	settingService := service.NewSettingService(userSettingRepository)
	dashboardRepository := repository.NewDashboardRepository(db)
	dashboardService := service.NewDashboardService(dashboardRepository, logger)
	authService := service.NewAuthService(userRepository, userSessionRepository, authChallengeRepository, tokenManager, cfg.Auth.TokenTTL())
	// Only the new notification table is migrated; existing tables are untouched.
	migrationCtx, cancelMigration := context.WithTimeout(context.Background(), 15*time.Second)
	notificationRepository := repository.NewNotificationRepository(db)
	migrationErr := notificationRepository.Migrate(migrationCtx)
	cancelMigration()
	if migrationErr != nil {
		return fmt.Errorf("初始化通知配置表失败: %w", migrationErr)
	}
	notificationService := service.NewNotificationService(notificationRepository, templateRepository, service.NewFeishuSender(dependencyMetrics), logger, cfg.Notification.PublicURL)
	portScanner, err := portscan.NewWorkerScanner()
	if err != nil {
		return fmt.Errorf("初始化端口扫描执行器失败: %w", err)
	}
	scanTaskService := service.NewScanTaskService(
		scanTaskRepository,
		vulnerabilityRepository,
		ignoreRules,
		assetDomainRepository,
		assetDomainScreenshotRepository,
		assetHostRepository,
		assetHostPortRepository,
		templateRepository,
		logger,
		cfg.RootDir,
		portScanner,
		notificationService,
	)
	attackPathTaskRepository := repository.NewAttackPathTaskRepository(db)
	scanReportRepository := repository.NewScanReportTaskRepository(db)
	reportMigrationCtx, cancelReportMigration := context.WithTimeout(context.Background(), 15*time.Second)
	reportMigrationErr := scanReportRepository.Migrate(reportMigrationCtx)
	cancelReportMigration()
	if reportMigrationErr != nil {
		return fmt.Errorf("初始化报告导出表失败: %w", reportMigrationErr)
	}
	scanReportService, err := service.NewScanReportTaskService(scanReportRepository, scanTaskRepository, scanTaskService, logger, cfg.RootDir)
	if err != nil {
		return fmt.Errorf("初始化报告导出服务失败: %w", err)
	}
	var attackPathProcessor service.AttackPathFileProcessor
	if cfg.AI.Model != "" || cfg.AI.UUAPID != "" {
		var tokenBytes [32]byte
		if _, err := rand.Read(tokenBytes[:]); err != nil {
			return fmt.Errorf("生成本地模型网关凭据失败: %w", err)
		}
		localToken := hex.EncodeToString(tokenBytes[:])
		gateway, err := service.NewAIForceClaudeGateway(cfg.AI.Model, cfg.AI.UUAPID, localToken, cfg.AI.PlatformHost, thirdPartyAPIKeyRepository, apiKeyBox, dependencyMetrics)
		if err != nil {
			return fmt.Errorf("初始化 AI Force 本地协议适配器失败: %w", err)
		}
		if cfg.AI.AttackPathMode != "cli" {
			modelCache, err := repository.NewAttackPathModelCacheRepository(context.Background(), filepath.Join(cfg.RootDir, "data", "attack-path-cache", "model-decisions.sqlite"))
			if err != nil {
				return fmt.Errorf("初始化攻击路径模型缓存失败: %w", err)
			}
			defer func() {
				if err := modelCache.Close(); err != nil {
					logger.Error("关闭攻击路径模型缓存失败", "error", err)
				}
			}()
			classifier := service.NewCachedAttackPathClassifier(
				service.NewAIForceAttackPathClassifier(gateway, apiKeyRateLimiter, cfg.AI.AttackPathConcurrency),
				modelCache, service.AIForcePlatformDescription, cfg.AI.Model,
			)
			if cfg.AI.AttackPathMode == "hybrid" {
				attackPathProcessor, err = service.NewHybridAttackPathProcessor(classifier, cfg.PromptFilePath(), cfg.AI.AttackPathConcurrency, cfg.AI.AttackPathBatchSize)
			} else {
				attackPathProcessor, err = service.NewBatchAttackPathProcessor(classifier, cfg.PromptFilePath(), cfg.AI.AttackPathConcurrency, cfg.AI.AttackPathBatchSize)
			}
			if err != nil {
				return fmt.Errorf("初始化攻击路径批量处理器失败: %w", err)
			}
		} else {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				return fmt.Errorf("启动 AI Force 本地协议适配器失败: %w", err)
			}
			defer listener.Close()
			gatewayServer := &http.Server{Handler: gateway}
			defer gatewayServer.Close()
			go func() {
				if serveErr := gatewayServer.Serve(listener); serveErr != nil && serveErr != http.ErrServerClosed {
					logger.Error("AI Force 本地协议适配器已停止", "error", serveErr)
				}
			}()
			attackPathProcessor, err = service.NewClaudeAttackPathProcessor(cfg.AI.ClaudeBinary, "http://"+listener.Addr().String(), localToken, cfg.AI.Model, cfg.PromptFilePath())
			if err != nil {
				return fmt.Errorf("初始化 Claude 攻击路径处理器失败: %w", err)
			}
		}
	}
	attackPathTaskService := service.NewAttackPathTaskService(attackPathTaskRepository, attackPathProcessor, logger, cfg.RootDir)

	processSource, ok := scanTaskService.(interface{ MonitorProcesses() *monitoring.Processes })
	if !ok {
		return fmt.Errorf("扫描服务未提供进程监控能力")
	}
	monitorHistoryRepository := repository.NewMonitorHistoryRepository(db)
	// A stable override preserves identity when a container hostname or deployment path changes.
	monitorIdentity := strings.TrimSpace(os.Getenv("MONITOR_INSTANCE_ID"))
	if monitorIdentity == "" {
		hostname, hostErr := os.Hostname()
		if hostErr != nil {
			return fmt.Errorf("获取监控实例标识失败: %w", hostErr)
		}
		monitorIdentity = hostname + "\x00" + cfg.RootDir + "\x00" + cfg.Address
	}
	monitorInstanceID := fmt.Sprintf("%x", sha256.Sum256([]byte(monitorIdentity)))
	monitorService := service.NewMonitorMetricService(filepath.Join(cfg.RootDir, "data"), service.MonitorOptions{
		StartedAt: startedAt, Dependencies: dependencyMetrics, Repository: repository.NewMonitorRepository(db),
		Processes: processSource.MonitorProcesses(), History: monitorHistoryRepository, InstanceID: monitorInstanceID, Logger: logger,
	})
	monitorRunner, ok := monitorService.(service.MonitorMetricRunner)
	if !ok {
		return fmt.Errorf("监控服务未提供后台采样能力")
	}
	router := api.NewRouter(
		logger,
		handler.NewAuthHandler(authService),
		authService,
		handler.NewTemplateHandler(templateService),
		handler.NewScanTaskHandler(scanTaskService, scanReportService),
		handler.NewVulnerabilityHandler(vulnerabilityService, service.NewVulnerabilityIgnoreRuleService(ignoreRules, logger)),
		handler.NewAssetDomainHandler(assetDomainService),
		handler.NewAssetHostHandler(assetHostService),
		handler.NewAssetConfigCenterHandler(assetConfigCenterService),
		handler.NewThirdPartyAPIKeyHandler(thirdPartyAPIKeyService, logger),
		handler.NewSettingHandler(settingService),
		handler.NewDashboardHandler(dashboardService),
		handler.NewVulnerabilityIntelligenceHandler(vulnerabilityIntelligenceService),
		handler.NewAttackPathTaskHandler(attackPathTaskService),
		handler.NewNotificationHandler(notificationService, logger),
		handler.NewDocDocumentHandler(docDocumentService),
		handler.NewSOCVulnerabilityHandler(service.NewSOCVulnerabilityService(thirdPartyAPIKeyService, apiKeyRateLimiter, dependencyMetrics), logger),
		handler.NewMonitorMetricHandler(monitorService),
		handler.NewScheduledJobHandler(scheduledJobService),
	)
	workerContext, stopWorkers := context.WithCancel(context.Background())
	defer stopWorkers()
	go monitorRunner.Run(workerContext)
	go attackPathTaskService.Run(workerContext)
	go notificationService.Run(workerContext)
	reportWorkerDone := make(chan struct{})
	go func() {
		defer close(reportWorkerDone)
		scanReportService.Run(workerContext)
	}()
	defer func() {
		stopWorkers()
		<-reportWorkerDone
	}()
	if err := schedulerManager.Start(context.Background()); err != nil {
		return fmt.Errorf("启动定时任务调度器失败: %w", err)
	}
	defer func() {
		if err := schedulerManager.Stop(context.Background()); err != nil {
			logger.Error("停止定时任务调度器失败", "error", err)
		}
	}()

	server := &http.Server{
		Addr:    cfg.Address,
		Handler: router,
	}

	logger.Info("server started", "addr", cfg.Address, "template_dir", cfg.TemplateDir)

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return fmt.Errorf("启动 HTTP 服务失败: %w", err)
	}

	return nil
}
