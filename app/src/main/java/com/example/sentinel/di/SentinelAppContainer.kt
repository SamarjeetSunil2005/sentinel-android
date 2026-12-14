package com.example.sentinel.di

import android.content.Context
import androidx.lifecycle.ViewModelProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.data.local.datastore.DataStoreSettingsRepository
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.net.SafeFetcher
import com.example.sentinel.data.repository.LocalIndicatorReputationProvider
import com.example.sentinel.data.repository.LocalMaintenanceRepository
import com.example.sentinel.data.repository.RoomAuditLogRepository
import com.example.sentinel.data.repository.RoomBatchScanRepository
import com.example.sentinel.data.repository.RoomCaseRepository
import com.example.sentinel.data.repository.RoomDeviceAuditRepository
import com.example.sentinel.data.repository.RoomDiagnosticsRepository
import com.example.sentinel.data.repository.RoomEventRepository
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.data.repository.RoomNetWatchRepository
import com.example.sentinel.data.repository.RoomUrlScanRepository
import com.example.sentinel.data.repository.RoomWatchlistRepository
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.platform.ConnectivityInspector
import com.example.sentinel.domain.platform.DevicePackageInspector
import com.example.sentinel.domain.platform.IsolatedApkAnalyzer
import com.example.sentinel.domain.platform.LinkSafeFetcher
import com.example.sentinel.domain.platform.NetWatchVpnController
import com.example.sentinel.domain.platform.QrImageDecoder
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.BatchScanRepository
import com.example.sentinel.domain.repository.CaseRepository
import com.example.sentinel.domain.repository.DeviceAuditRepository
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.DiagnosticsRepository
import com.example.sentinel.domain.repository.EventRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.MaintenanceRepository
import com.example.sentinel.domain.repository.NetWatchRepository
import com.example.sentinel.domain.repository.ReputationProvider
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.repository.UrlScanRepository
import com.example.sentinel.domain.repository.WatchlistRepository
import com.example.sentinel.domain.usecase.AddSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.AddToWatchlistUseCase
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.BuildDiagnosticExportUseCase
import com.example.sentinel.domain.usecase.DeleteFileSampleUseCase
import com.example.sentinel.domain.usecase.DeleteUrlScanUseCase
import com.example.sentinel.domain.usecase.EvaluateDnsPolicyUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.InspectFileWorkbenchUseCase
import com.example.sentinel.domain.usecase.ObserveActivityTrendUseCase
import com.example.sentinel.domain.usecase.ObserveDashboardSummaryUseCase
import com.example.sentinel.domain.usecase.ObserveDeviceAuditHistoryUseCase
import com.example.sentinel.domain.usecase.ObserveLatestDeviceAuditUseCase
import com.example.sentinel.domain.usecase.ObserveUrlScansUseCase
import com.example.sentinel.domain.usecase.PrepareBatchPlanUseCase
import com.example.sentinel.domain.usecase.ReadFileHexPageUseCase
import com.example.sentinel.domain.usecase.RefreshNetworkOverviewUseCase
import com.example.sentinel.domain.usecase.RemoveSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.RunBatchFileScanUseCase
import com.example.sentinel.domain.usecase.RunDeepApkAnalysisUseCase
import com.example.sentinel.domain.usecase.RunDeviceAuditUseCase
import com.example.sentinel.domain.usecase.RunRetentionCleanupUseCase
import com.example.sentinel.domain.usecase.RunSelfTestUseCase
import com.example.sentinel.domain.usecase.VerifyAuditChainUseCase
import com.example.sentinel.domain.usecase.VerifyWatchlistEntryUseCase
import com.example.sentinel.domain.usecase.WipeAllDataUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.feature.cases.CasesViewModel
import com.example.sentinel.feature.dashboard.DashboardViewModel
import com.example.sentinel.feature.deviceaudit.DeviceAuditViewModel
import com.example.sentinel.feature.diagnostics.DiagnosticsViewModel
import com.example.sentinel.feature.filesleuth.FileSleuthViewModel
import com.example.sentinel.feature.netwatch.NetWatchViewModel
import com.example.sentinel.feature.phishlens.PhishLensViewModel
import com.example.sentinel.feature.settings.SettingsViewModel
import com.example.sentinel.feature.watchlist.WatchlistViewModel
import com.example.sentinel.platform.capability.AndroidCapabilityInspector
import com.example.sentinel.platform.connectivity.AndroidConnectivityInspector
import com.example.sentinel.platform.diagnostics.AndroidDiagnosticsPlatformBridge
import com.example.sentinel.platform.diagnostics.AndroidSentinelClock
import com.example.sentinel.platform.files.AndroidQrImageDecoder
import com.example.sentinel.platform.files.IsolatedApkAnalysisClient
import com.example.sentinel.platform.files.SafSampleQuarantineStore
import com.example.sentinel.platform.packages.AndroidAppIconLoader
import com.example.sentinel.platform.packages.AndroidDevicePackageInspector
import com.example.sentinel.platform.vpn.AndroidNetWatchVpnController

/**
 * Sole composition root wiring Data, Platform, Domain, and ViewModel factories (D-037).
 */
class SentinelAppContainer(context: Context) {
    private val appContext = context.applicationContext

    val dispatchers: DispatcherProvider = DefaultDispatcherProvider()
    val clock: SentinelClock = AndroidSentinelClock()

    val database: SentinelDatabase = SentinelDatabase.create(appContext)
    val sampleQuarantineStore: SampleQuarantineStore = SafSampleQuarantineStore(appContext)
    val isolatedApkAnalyzer: IsolatedApkAnalyzer = IsolatedApkAnalysisClient(appContext)
    val qrImageDecoder: QrImageDecoder = AndroidQrImageDecoder(appContext)
    val capabilityInspector: CapabilityInspector = AndroidCapabilityInspector(appContext)
    val connectivityInspector: ConnectivityInspector = AndroidConnectivityInspector(appContext, clock)
    val netWatchVpnController: NetWatchVpnController = AndroidNetWatchVpnController(appContext, connectivityInspector)
    val devicePackageInspector: DevicePackageInspector = AndroidDevicePackageInspector(appContext)
    val appIconLoader: AndroidAppIconLoader = AndroidAppIconLoader(appContext)

    val settingsRepository: SettingsRepository = DataStoreSettingsRepository(appContext)
    val diagnosticsPlatformBridge: DiagnosticsPlatformBridge = AndroidDiagnosticsPlatformBridge(
        context = appContext,
        settingsRepository = settingsRepository
    )
    val diagnosticsRepository: DiagnosticsRepository = RoomDiagnosticsRepository(
        database = database,
        sampleStore = sampleQuarantineStore,
        settingsRepository = settingsRepository,
        platformBridge = diagnosticsPlatformBridge,
        clock = clock,
        dispatchers = dispatchers
    )
    val auditLogRepository: AuditLogRepository = RoomAuditLogRepository(
        database = database,
        clock = clock,
        dispatchers = dispatchers
    )

    val fileAnalysisRepository: FileAnalysisRepository = RoomFileAnalysisRepository(
        database = database,
        sampleStore = sampleQuarantineStore
    )
    val batchScanRepository: BatchScanRepository = RoomBatchScanRepository(
        database = database,
        clock = clock
    )
    val deviceAuditRepository: DeviceAuditRepository = RoomDeviceAuditRepository(database)
    val urlScanRepository: UrlScanRepository = RoomUrlScanRepository(database)
    val netWatchRepository: NetWatchRepository = RoomNetWatchRepository(database)
    val localReputationProvider: ReputationProvider = LocalIndicatorReputationProvider(database)
    val linkSafeFetcher: LinkSafeFetcher = SafeFetcher()
    val eventRepository: EventRepository = RoomEventRepository(
        database = database,
        clock = clock
    )
    val caseRepository: CaseRepository = RoomCaseRepository(
        database = database,
        clock = clock,
        auditLogRepository = auditLogRepository
    )
    val watchlistRepository: WatchlistRepository = RoomWatchlistRepository(
        database = database,
        clock = clock,
        auditLogRepository = auditLogRepository
    )
    val maintenanceRepository: MaintenanceRepository = LocalMaintenanceRepository(
        database = database,
        sampleStore = sampleQuarantineStore,
        settingsRepository = settingsRepository,
        diagnosticsPlatformBridge = diagnosticsPlatformBridge
    )

    val importAndAnalyzeFileUseCase = ImportAndAnalyzeFileUseCase(
        sampleStore = sampleQuarantineStore,
        fileRepository = fileAnalysisRepository,
        settingsRepository = settingsRepository,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )

    val prepareBatchPlanUseCase = PrepareBatchPlanUseCase(
        sampleStore = sampleQuarantineStore,
        settingsRepository = settingsRepository,
        dispatchers = dispatchers
    )

    val runBatchFileScanUseCase = RunBatchFileScanUseCase(
        importAndAnalyzeFile = importAndAnalyzeFileUseCase,
        batchRepository = batchScanRepository,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )

    val deleteFileSampleUseCase = DeleteFileSampleUseCase(
        sampleStore = sampleQuarantineStore,
        fileRepository = fileAnalysisRepository,
        dispatchers = dispatchers,
        auditLogRepository = auditLogRepository,
        operationRecorder = diagnosticsRepository
    )

    val inspectFileWorkbenchUseCase = InspectFileWorkbenchUseCase(
        sampleStore = sampleQuarantineStore,
        fileRepository = fileAnalysisRepository,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )

    val readFileHexPageUseCase = ReadFileHexPageUseCase(
        sampleStore = sampleQuarantineStore,
        dispatchers = dispatchers
    )

    val runDeepApkAnalysisUseCase = RunDeepApkAnalysisUseCase(
        isolatedApkAnalyzer = isolatedApkAnalyzer,
        fileRepository = fileAnalysisRepository,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )

    val runDeviceAuditUseCase = RunDeviceAuditUseCase(
        inspector = devicePackageInspector,
        repository = deviceAuditRepository,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )

    val observeLatestDeviceAuditUseCase = ObserveLatestDeviceAuditUseCase(deviceAuditRepository)
    val observeDeviceAuditHistoryUseCase = ObserveDeviceAuditHistoryUseCase(deviceAuditRepository)

    val analyzeUrlUseCase = AnalyzeUrlUseCase(
        urlScanRepository = urlScanRepository,
        reputationProviders = listOf(localReputationProvider),
        safeFetcher = linkSafeFetcher,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository,
        auditLogRepository = auditLogRepository
    )
    val observeUrlScansUseCase = ObserveUrlScansUseCase(urlScanRepository)
    val deleteUrlScanUseCase = DeleteUrlScanUseCase(
        repository = urlScanRepository,
        dispatchers = dispatchers,
        auditLogRepository = auditLogRepository
    )

    val refreshNetworkOverviewUseCase = RefreshNetworkOverviewUseCase(
        connectivityInspector = connectivityInspector,
        repository = netWatchRepository,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )
    val addSecurityBlockedDomainUseCase = AddSecurityBlockedDomainUseCase(
        repository = netWatchRepository,
        clock = clock,
        dispatchers = dispatchers,
        auditLogRepository = auditLogRepository
    )
    val removeSecurityBlockedDomainUseCase = RemoveSecurityBlockedDomainUseCase(
        repository = netWatchRepository,
        dispatchers = dispatchers,
        auditLogRepository = auditLogRepository
    )
    val evaluateDnsPolicyUseCase = EvaluateDnsPolicyUseCase(
        repository = netWatchRepository,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )

    val observeDashboardSummaryUseCase = ObserveDashboardSummaryUseCase(
        fileRepository = fileAnalysisRepository,
        eventRepository = eventRepository,
        caseRepository = caseRepository,
        capabilityInspector = capabilityInspector,
        deviceAuditRepository = deviceAuditRepository,
        urlScanRepository = urlScanRepository
    )

    val observeActivityTrendUseCase = ObserveActivityTrendUseCase(
        fileRepository = fileAnalysisRepository,
        urlScanRepository = urlScanRepository,
        deviceAuditRepository = deviceAuditRepository,
        eventRepository = eventRepository,
        clock = clock
    )

    val wipeAllDataUseCase = WipeAllDataUseCase(
        maintenanceRepository = maintenanceRepository,
        dispatchers = dispatchers
    )

    val runSelfTestUseCase = RunSelfTestUseCase(
        diagnosticsRepository = diagnosticsRepository,
        auditLogRepository = auditLogRepository,
        capabilityInspector = capabilityInspector,
        platformBridge = diagnosticsPlatformBridge,
        clock = clock,
        dispatchers = dispatchers
    )

    val buildDiagnosticExportUseCase = BuildDiagnosticExportUseCase(
        diagnosticsRepository = diagnosticsRepository,
        auditLogRepository = auditLogRepository,
        capabilityInspector = capabilityInspector,
        settingsRepository = settingsRepository,
        fileAnalysisRepository = fileAnalysisRepository,
        platformBridge = diagnosticsPlatformBridge,
        clock = clock,
        dispatchers = dispatchers
    )

    val runRetentionCleanupUseCase = RunRetentionCleanupUseCase(
        diagnosticsRepository = diagnosticsRepository,
        auditLogRepository = auditLogRepository,
        dispatchers = dispatchers
    )

    val verifyAuditChainUseCase = VerifyAuditChainUseCase(
        auditLogRepository = auditLogRepository,
        diagnosticsRepository = diagnosticsRepository,
        dispatchers = dispatchers
    )

    val exportCaseReportUseCase = com.example.sentinel.domain.usecase.ExportCaseReportUseCase(
        caseRepository = caseRepository,
        platformBridge = diagnosticsPlatformBridge,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository,
        auditLogRepository = auditLogRepository
    )

    val addToWatchlistUseCase = AddToWatchlistUseCase(
        watchlistRepository = watchlistRepository,
        sampleStore = sampleQuarantineStore,
        settingsRepository = settingsRepository,
        dispatchers = dispatchers
    )

    val verifyWatchlistEntryUseCase = VerifyWatchlistEntryUseCase(
        watchlistRepository = watchlistRepository,
        sampleStore = sampleQuarantineStore,
        settingsRepository = settingsRepository,
        clock = clock,
        dispatchers = dispatchers,
        operationRecorder = diagnosticsRepository
    )

    fun dashboardViewModelFactory(): ViewModelProvider.Factory =
        DashboardViewModel.factory(
            useCase = observeDashboardSummaryUseCase,
            observeActivityTrend = observeActivityTrendUseCase
        )

    fun fileSleuthViewModelFactory(): ViewModelProvider.Factory =
        FileSleuthViewModel.factory(
            fileRepository = fileAnalysisRepository,
            settingsRepository = settingsRepository,
            importAndAnalyzeFile = importAndAnalyzeFileUseCase,
            deleteFileSample = deleteFileSampleUseCase,
            inspectFileWorkbench = inspectFileWorkbenchUseCase,
            readFileHexPage = readFileHexPageUseCase,
            runDeepApkAnalysis = runDeepApkAnalysisUseCase,
            batchScanRepository = batchScanRepository,
            prepareBatchPlan = prepareBatchPlanUseCase,
            runBatchFileScan = runBatchFileScanUseCase
        )

    fun deviceAuditViewModelFactory(): ViewModelProvider.Factory =
        DeviceAuditViewModel.factory(
            runDeviceAudit = runDeviceAuditUseCase,
            observeLatestAudit = observeLatestDeviceAuditUseCase,
            observeAuditHistory = observeDeviceAuditHistoryUseCase,
            repository = deviceAuditRepository
        )

    fun phishLensViewModelFactory(): ViewModelProvider.Factory =
        PhishLensViewModel.factory(
            analyzeUrl = analyzeUrlUseCase,
            observeUrlScans = observeUrlScansUseCase,
            deleteUrlScan = deleteUrlScanUseCase,
            qrImageDecoder = qrImageDecoder,
            operationRecorder = diagnosticsRepository
        )

    fun netWatchViewModelFactory(): ViewModelProvider.Factory =
        NetWatchViewModel.factory(
            refreshNetworkOverview = refreshNetworkOverviewUseCase,
            addSecurityBlockedDomain = addSecurityBlockedDomainUseCase,
            removeSecurityBlockedDomain = removeSecurityBlockedDomainUseCase,
            evaluateDnsPolicy = evaluateDnsPolicyUseCase,
            repository = netWatchRepository,
            vpnController = netWatchVpnController
        )

    fun casesViewModelFactory(): ViewModelProvider.Factory =
        CasesViewModel.factory(
            caseRepository = caseRepository,
            fileAnalysisRepository = fileAnalysisRepository,
            eventRepository = eventRepository
        )

    fun caseDetailViewModelFactory(): ViewModelProvider.Factory =
        com.example.sentinel.feature.cases.CaseDetailViewModel.factory(
            caseRepository = caseRepository,
            exportCaseReport = exportCaseReportUseCase
        )

    fun watchlistViewModelFactory(): ViewModelProvider.Factory =
        WatchlistViewModel.factory(
            watchlistRepository = watchlistRepository,
            addToWatchlist = addToWatchlistUseCase,
            verifyWatchlistEntry = verifyWatchlistEntryUseCase
        )

    fun settingsViewModelFactory(): ViewModelProvider.Factory =
        SettingsViewModel.factory(
            settingsRepository = settingsRepository,
            wipeAllData = wipeAllDataUseCase,
            auditLogRepository = auditLogRepository
        )

    fun diagnosticsViewModelFactory(): ViewModelProvider.Factory =
        DiagnosticsViewModel.factory(
            diagnosticsRepository = diagnosticsRepository,
            auditLogRepository = auditLogRepository,
            settingsRepository = settingsRepository,
            capabilityInspector = capabilityInspector,
            platformBridge = diagnosticsPlatformBridge,
            runSelfTestUseCase = runSelfTestUseCase,
            buildDiagnosticExportUseCase = buildDiagnosticExportUseCase,
            runRetentionCleanupUseCase = runRetentionCleanupUseCase,
            verifyAuditChainUseCase = verifyAuditChainUseCase,
            clock = clock
        )
}
