package com.example.sentinel.feature.diagnostics

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.DiagnosticLogFilter
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.DiagnosticsRepository
import com.example.sentinel.domain.repository.OperationFilter
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.BuildDiagnosticExportUseCase
import com.example.sentinel.domain.usecase.RunRetentionCleanupUseCase
import com.example.sentinel.domain.usecase.RunSelfTestUseCase
import com.example.sentinel.domain.usecase.VerifyAuditChainUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.AuditChainStatus
import com.example.sentinel.engine.diagnostics.AuditChainVerification
import com.example.sentinel.engine.diagnostics.AuditLogRecord
import com.example.sentinel.engine.diagnostics.DiagnosticExportBundle
import com.example.sentinel.engine.diagnostics.DiagnosticExportOptions
import com.example.sentinel.engine.diagnostics.DiagnosticHealthStatus
import com.example.sentinel.engine.diagnostics.DiagnosticLogEntry
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.OperationDetail
import com.example.sentinel.engine.diagnostics.OperationRun
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.OperationWaterfallCalculator
import com.example.sentinel.engine.diagnostics.RetentionCleanupResult
import com.example.sentinel.engine.diagnostics.SelfTestReport
import com.example.sentinel.engine.diagnostics.SlowestStagesSummary
import com.example.sentinel.engine.diagnostics.StorageDiagnosticsSummary
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class DiagnosticsTab(val label: String, val testTag: String) {
    OVERVIEW("Overview", "diag_tab_overview"),
    OPERATIONS("Operations", "diag_tab_operations"),
    LOGS("Logs", "diag_tab_logs"),
    SELF_TEST("Self-Test", "diag_tab_self_test"),
    EXPORT("Export", "diag_tab_export")
}

enum class DiagnosticsLogFilterCategory(val label: String, val testTag: String) {
    ALL("All", "diag_log_cat_all"),
    ERRORS("Errors", "diag_log_cat_errors"),
    WARNINGS("Warnings", "diag_log_cat_warnings"),
    OPERATIONS("Operations", "diag_log_cat_operations"),
    FILE_ANALYSIS("File analysis", "diag_log_cat_file_analysis"),
    DEVICE_SECURITY("Device security", "diag_log_cat_device_security"),
    PHISHLENS("PhishLens", "diag_log_cat_phishlens"),
    NETWATCH("NetWatch", "diag_log_cat_netwatch"),
    DATABASE("Database", "diag_log_cat_database"),
    AUDIT("Audit", "diag_log_cat_audit")
}

data class PendingExportShare(
    val uriString: String,
    val mimeType: String,
    val fileName: String
)

data class DiagnosticsUiState(
    val selectedTab: DiagnosticsTab = DiagnosticsTab.OVERVIEW,
    val appVersion: String = "1.0.0",
    val environmentLabel: String = "android",
    val healthStatus: DiagnosticHealthStatus = DiagnosticHealthStatus.HEALTHY,
    val storageSummary: StorageDiagnosticsSummary? = null,
    val capabilities: List<CapabilityStatus> = emptyList(),
    val auditVerification: AuditChainVerification? = null,
    val recentAuditRecords: List<AuditLogRecord> = emptyList(),
    val totalOperationCount: Int = 0,
    val recentErrorCount24h: Int = 0,
    val lastSelfTestOperation: OperationRun? = null,
    val lastFailedOperation: OperationRun? = null,
    val slowestStages: SlowestStagesSummary? = null,
    val debugLoggingEnabled: Boolean = false,
    val operationModuleFilter: SourceModule? = null,
    val operationStatusFilter: OperationStatus? = null,
    val operationSearchQuery: String = "",
    val operations: List<OperationRun> = emptyList(),
    val logLevelFilter: DiagnosticLogLevel? = null,
    val logCategoryFilter: DiagnosticsLogFilterCategory = DiagnosticsLogFilterCategory.ALL,
    val logLimit: Int = 50,
    val logs: List<DiagnosticLogEntry> = emptyList(),
    val isRunningSelfTest: Boolean = false,
    val latestSelfTest: SelfTestReport? = null,
    val isRunningCleanup: Boolean = false,
    val lastCleanupResult: RetentionCleanupResult? = null,
    val exportOptions: DiagnosticExportOptions = DiagnosticExportOptions(),
    val exportPreview: DiagnosticExportBundle? = null,
    val isBuildingExport: Boolean = false,
    val pendingShare: PendingExportShare? = null,
    val bannerMessage: String? = null
)

@OptIn(ExperimentalCoroutinesApi::class)
class DiagnosticsViewModel(
    private val diagnosticsRepository: DiagnosticsRepository,
    private val auditLogRepository: AuditLogRepository,
    private val settingsRepository: SettingsRepository,
    private val capabilityInspector: CapabilityInspector,
    private val platformBridge: DiagnosticsPlatformBridge,
    private val runSelfTestUseCase: RunSelfTestUseCase,
    private val buildDiagnosticExportUseCase: BuildDiagnosticExportUseCase,
    private val runRetentionCleanupUseCase: RunRetentionCleanupUseCase,
    private val verifyAuditChainUseCase: VerifyAuditChainUseCase,
    private val clock: SentinelClock
) : ViewModel() {

    private val selectedTab = MutableStateFlow(DiagnosticsTab.OVERVIEW)
    private val opModuleFilter = MutableStateFlow<SourceModule?>(null)
    private val opStatusFilter = MutableStateFlow<OperationStatus?>(null)
    private val opSearchQuery = MutableStateFlow("")
    private val logLevelFilter = MutableStateFlow<DiagnosticLogLevel?>(null)
    private val logCategoryFilter = MutableStateFlow(DiagnosticsLogFilterCategory.ALL)
    private val logLimit = MutableStateFlow(50)

    private val storageSummary = MutableStateFlow<StorageDiagnosticsSummary?>(null)
    private val auditVerification = MutableStateFlow<AuditChainVerification?>(null)
    private val slowestStages = MutableStateFlow<SlowestStagesSummary?>(null)
    private val isRunningSelfTest = MutableStateFlow(false)
    private val latestSelfTest = MutableStateFlow<SelfTestReport?>(null)
    private val isRunningCleanup = MutableStateFlow(false)
    private val lastCleanupResult = MutableStateFlow<RetentionCleanupResult?>(null)
    private val exportOptions = MutableStateFlow(DiagnosticExportOptions())
    private val exportPreview = MutableStateFlow<DiagnosticExportBundle?>(null)
    private val isBuildingExport = MutableStateFlow(false)
    private val pendingShare = MutableStateFlow<PendingExportShare?>(null)
    private val bannerMessage = MutableStateFlow<String?>(null)

    private val operationsFlow = combine(
        opModuleFilter,
        opStatusFilter,
        opSearchQuery
    ) { module, status, query ->
        OperationFilter(
            sourceModule = module,
            status = status,
            searchQuery = query,
            limit = 100
        )
    }.flatMapLatest { filter ->
        diagnosticsRepository.observeOperations(filter)
    }

    private val logsFlow = combine(
        logLevelFilter,
        logLimit,
        settingsRepository.settings
    ) { level, limit, settings ->
        DiagnosticLogFilter(
            levels = level?.let { setOf(it) },
            includeDebug = settings.debugLoggingEnabled,
            limit = limit
        )
    }.flatMapLatest { filter ->
        diagnosticsRepository.observeDiagnosticLogs(filter)
    }

    private val overviewCountsFlow = combine(
        diagnosticsRepository.observeTotalOperationCount(),
        diagnosticsRepository.observeRecentErrorCount(clock.nowUtcMs() - 86_400_000L),
        diagnosticsRepository.observeLastSuccessfulOperation(OperationType.SELF_TEST),
        diagnosticsRepository.observeLastFailedOrInterruptedOperation(),
        auditLogRepository.observeRecentAuditRecords(limit = 30)
    ) { totalOps, errors24h, lastSelfTestOp, lastFailedOp, auditRows ->
        OverviewMetrics(totalOps, errors24h, lastSelfTestOp, lastFailedOp, auditRows)
    }

    private val filterStateFlow = combine(
        selectedTab,
        opModuleFilter,
        opStatusFilter,
        opSearchQuery,
        combine(logLevelFilter, logCategoryFilter) { lvl, cat -> lvl to cat }
    ) { tab, mod, status, query, (logLvl, logCat) ->
        FilterInputs(tab, mod, status, query, logLvl, logCat)
    }

    private val actionStateFlow = combine(
        storageSummary,
        auditVerification,
        slowestStages,
        combine(isRunningSelfTest, latestSelfTest, isRunningCleanup) { runningSt, selfTest, runningClean ->
            Triple(runningSt, selfTest, runningClean)
        }
    ) { storage, auditVer, slowest, (runningSt, selfTest, runningClean) ->
        ActionInputs(storage, auditVer, slowest, runningSt, selfTest, runningClean)
    }

    private val exportStateFlow = combine(
        exportOptions,
        exportPreview,
        isBuildingExport,
        pendingShare,
        bannerMessage
    ) { opts, preview, building, share, banner ->
        ExportInputs(opts, preview, building, share, banner)
    }

    val uiState: StateFlow<DiagnosticsUiState> = combine(
        filterStateFlow,
        actionStateFlow,
        exportStateFlow,
        overviewCountsFlow,
        combine(operationsFlow, logsFlow, settingsRepository.settings, logLimit, lastCleanupResult) { ops, logs, settings, limit, cleanup ->
            StreamInputs(ops, logs, settings.debugLoggingEnabled, limit, cleanup)
        }
    ) { filters, actions, exports, overview, streams ->
        DiagnosticsUiState(
            selectedTab = filters.tab,
            appVersion = platformBridge.appVersion,
            environmentLabel = platformBridge.environmentLabel,
            healthStatus = diagnosticsRepository.currentHealthStatus(),
            storageSummary = actions.storage,
            capabilities = capabilityInspector.inspectCurrentCapabilities(),
            auditVerification = actions.auditVerification,
            recentAuditRecords = overview.auditRows,
            totalOperationCount = overview.totalOps,
            recentErrorCount24h = overview.errors24h,
            lastSelfTestOperation = overview.lastSelfTestOp,
            lastFailedOperation = overview.lastFailedOp,
            slowestStages = actions.slowestStages,
            debugLoggingEnabled = streams.debugLoggingEnabled,
            operationModuleFilter = filters.mod,
            operationStatusFilter = filters.status,
            operationSearchQuery = filters.query,
            operations = streams.ops,
            logLevelFilter = filters.logLevel,
            logCategoryFilter = filters.logCategory,
            logLimit = streams.logLimit,
            logs = streams.logs,
            isRunningSelfTest = actions.runningSelfTest,
            latestSelfTest = actions.selfTest,
            isRunningCleanup = actions.runningCleanup,
            lastCleanupResult = streams.cleanupResult,
            exportOptions = exports.options,
            exportPreview = exports.preview,
            isBuildingExport = exports.isBuilding,
            pendingShare = exports.pendingShare,
            bannerMessage = exports.banner
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = DiagnosticsUiState(
            appVersion = platformBridge.appVersion,
            environmentLabel = platformBridge.environmentLabel,
            capabilities = capabilityInspector.inspectCurrentCapabilities()
        )
    )

    init {
        refreshOverview()
    }

    fun selectTab(tab: DiagnosticsTab) {
        selectedTab.value = tab
        if (tab == DiagnosticsTab.EXPORT && exportPreview.value == null) {
            refreshExportPreview()
        } else if (tab == DiagnosticsTab.OVERVIEW) {
            refreshOverview()
        }
    }

    fun refreshOverview() {
        viewModelScope.launch {
            runCatching {
                storageSummary.value = diagnosticsRepository.getStorageSummary()
            }
            runCatching {
                auditVerification.value = verifyAuditChainUseCase()
            }
            runCatching {
                val thirtyDaysAgo = clock.nowUtcMs() - 30L * 86_400_000L
                val recentOps = diagnosticsRepository.getOperationsSince(
                    sinceUtcMs = thirtyDaysAgo,
                    limit = 100
                )
                slowestStages.value = OperationWaterfallCalculator.computeSlowestStages(
                    operations = recentOps,
                    windowLabel = "Last 30 days"
                )
            }
        }
    }

    fun verifyAuditChain() {
        viewModelScope.launch {
            val result = verifyAuditChainUseCase()
            auditVerification.value = result
            bannerMessage.value = when (result.status) {
                AuditChainStatus.VALID -> "Audit hash chain verified (${result.checkedCount} record(s))."
                AuditChainStatus.EMPTY -> "Audit log is empty (no records yet)."
                AuditChainStatus.BROKEN -> "Audit hash chain integrity mismatch detected at record #${result.firstBrokenRecordId}."
                AuditChainStatus.UNAVAILABLE -> result.detail
            }
        }
    }

    fun runSelfTest() {
        if (isRunningSelfTest.value) return
        viewModelScope.launch {
            isRunningSelfTest.value = true
            try {
                when (val outcome = runSelfTestUseCase()) {
                    is Outcome.Success -> {
                        latestSelfTest.value = outcome.value
                        refreshOverview()
                        if (selectedTab.value == DiagnosticsTab.EXPORT) {
                            refreshExportPreview()
                        }
                    }
                    is Outcome.Failure -> {
                        bannerMessage.value = outcome.error.userMessage
                    }
                }
            } finally {
                isRunningSelfTest.value = false
            }
        }
    }

    fun runRetentionCleanup() {
        if (isRunningCleanup.value) return
        viewModelScope.launch {
            isRunningCleanup.value = true
            try {
                when (val outcome = runRetentionCleanupUseCase(dryRun = false)) {
                    is Outcome.Success -> {
                        val res = outcome.value
                        lastCleanupResult.value = res
                        bannerMessage.value =
                            "Cleanup complete: ${res.operationRunsPruned} op(s), ${res.diagnosticLogsPruned} log(s), ${res.expiredQuarantineFilesDeleted} expired file(s) pruned."
                        refreshOverview()
                    }
                    is Outcome.Failure -> {
                        bannerMessage.value = outcome.error.userMessage
                    }
                }
            } finally {
                isRunningCleanup.value = false
            }
        }
    }

    fun setDebugLoggingEnabled(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepository.setDebugLoggingEnabled(enabled)
            runCatching {
                auditLogRepository.append(
                    actor = "USER",
                    action = "DEBUG_LOGGING_TOGGLED",
                    targetKind = "SETTINGS",
                    targetId = "debug_logging_enabled",
                    details = mapOf("enabled" to enabled)
                )
            }
            bannerMessage.value = if (enabled) {
                "Verbose local diagnostic logging enabled (sensitive fields remain redacted)."
            } else {
                "Verbose local diagnostic logging disabled."
            }
            refreshOverview()
        }
    }

    fun setOperationModuleFilter(module: SourceModule?) {
        opModuleFilter.value = module
    }

    fun setOperationStatusFilter(status: OperationStatus?) {
        opStatusFilter.value = status
    }

    fun setOperationSearchQuery(query: String) {
        opSearchQuery.value = query
    }

    fun setLogLevelFilter(level: DiagnosticLogLevel?) {
        logLevelFilter.value = level
        logCategoryFilter.value = when (level) {
            DiagnosticLogLevel.ERROR -> DiagnosticsLogFilterCategory.ERRORS
            DiagnosticLogLevel.WARN -> DiagnosticsLogFilterCategory.WARNINGS
            else -> DiagnosticsLogFilterCategory.ALL
        }
    }

    fun selectLogCategory(category: DiagnosticsLogFilterCategory) {
        logCategoryFilter.value = category
        logLevelFilter.value = when (category) {
            DiagnosticsLogFilterCategory.ERRORS -> DiagnosticLogLevel.ERROR
            DiagnosticsLogFilterCategory.WARNINGS -> DiagnosticLogLevel.WARN
            else -> null
        }
    }

    fun loadMoreLogs() {
        logLimit.update { (it + 50).coerceAtMost(500) }
    }

    fun updateExportOptions(transform: (DiagnosticExportOptions) -> DiagnosticExportOptions) {
        exportOptions.update(transform)
        refreshExportPreview()
    }

    fun refreshExportPreview() {
        viewModelScope.launch {
            isBuildingExport.value = true
            try {
                when (val outcome = buildDiagnosticExportUseCase.buildPreview(exportOptions.value, latestSelfTest.value)) {
                    is Outcome.Success -> exportPreview.value = outcome.value
                    is Outcome.Failure -> bannerMessage.value = outcome.error.userMessage
                }
            } finally {
                isBuildingExport.value = false
            }
        }
    }

    fun exportAndShare() {
        if (isBuildingExport.value) return
        viewModelScope.launch {
            isBuildingExport.value = true
            try {
                when (val outcome = buildDiagnosticExportUseCase.exportToShareUri(exportOptions.value, latestSelfTest.value)) {
                    is Outcome.Success -> {
                        val (bundle, uriString) = outcome.value
                        exportPreview.value = bundle
                        pendingShare.value = PendingExportShare(
                            uriString = uriString,
                            mimeType = bundle.format.mimeType,
                            fileName = bundle.fileName
                        )
                        refreshOverview()
                    }
                    is Outcome.Failure -> {
                        bannerMessage.value = outcome.error.userMessage
                    }
                }
            } finally {
                isBuildingExport.value = false
            }
        }
    }

    fun consumePendingShare() {
        pendingShare.value = null
    }

    fun clearBannerMessage() {
        bannerMessage.value = null
    }

    fun observeOperationDetail(operationId: String): StateFlow<OperationDetail?> =
        diagnosticsRepository.observeOperationDetail(operationId).stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5_000),
            initialValue = null
        )

    private data class OverviewMetrics(
        val totalOps: Int,
        val errors24h: Int,
        val lastSelfTestOp: OperationRun?,
        val lastFailedOp: OperationRun?,
        val auditRows: List<AuditLogRecord>
    )

    private data class FilterInputs(
        val tab: DiagnosticsTab,
        val mod: SourceModule?,
        val status: OperationStatus?,
        val query: String,
        val logLevel: DiagnosticLogLevel?,
        val logCategory: DiagnosticsLogFilterCategory
    )

    private data class ActionInputs(
        val storage: StorageDiagnosticsSummary?,
        val auditVerification: AuditChainVerification?,
        val slowestStages: SlowestStagesSummary?,
        val runningSelfTest: Boolean,
        val selfTest: SelfTestReport?,
        val runningCleanup: Boolean
    )

    private data class ExportInputs(
        val options: DiagnosticExportOptions,
        val preview: DiagnosticExportBundle?,
        val isBuilding: Boolean,
        val pendingShare: PendingExportShare?,
        val banner: String?
    )

    private data class StreamInputs(
        val ops: List<OperationRun>,
        val logs: List<DiagnosticLogEntry>,
        val debugLoggingEnabled: Boolean,
        val logLimit: Int,
        val cleanupResult: RetentionCleanupResult?
    )

    companion object {
        fun factory(
            diagnosticsRepository: DiagnosticsRepository,
            auditLogRepository: AuditLogRepository,
            settingsRepository: SettingsRepository,
            capabilityInspector: CapabilityInspector,
            platformBridge: DiagnosticsPlatformBridge,
            runSelfTestUseCase: RunSelfTestUseCase,
            buildDiagnosticExportUseCase: BuildDiagnosticExportUseCase,
            runRetentionCleanupUseCase: RunRetentionCleanupUseCase,
            verifyAuditChainUseCase: VerifyAuditChainUseCase,
            clock: SentinelClock
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T = DiagnosticsViewModel(
                diagnosticsRepository = diagnosticsRepository,
                auditLogRepository = auditLogRepository,
                settingsRepository = settingsRepository,
                capabilityInspector = capabilityInspector,
                platformBridge = platformBridge,
                runSelfTestUseCase = runSelfTestUseCase,
                buildDiagnosticExportUseCase = buildDiagnosticExportUseCase,
                runRetentionCleanupUseCase = runRetentionCleanupUseCase,
                verifyAuditChainUseCase = verifyAuditChainUseCase,
                clock = clock
            ) as T
        }
    }
}
