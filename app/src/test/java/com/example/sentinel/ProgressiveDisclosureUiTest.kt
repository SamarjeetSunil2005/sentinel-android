package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.repository.RoomDeviceAuditRepository
import com.example.sentinel.data.repository.RoomNetWatchRepository
import com.example.sentinel.di.SentinelAppContainer
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.platform.DevicePackageInspector
import com.example.sentinel.domain.usecase.AddSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.EvaluateDnsPolicyUseCase
import com.example.sentinel.domain.usecase.ObserveDeviceAuditHistoryUseCase
import com.example.sentinel.domain.usecase.ObserveLatestDeviceAuditUseCase
import com.example.sentinel.domain.usecase.RefreshNetworkOverviewUseCase
import com.example.sentinel.domain.usecase.RemoveSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.RunDeviceAuditUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.device.AppPermissionSnapshot
import com.example.sentinel.engine.device.AppSnapshot
import com.example.sentinel.engine.device.DeviceInspectionInput
import com.example.sentinel.engine.device.DevicePostureCheck
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.device.PermissionCategory
import com.example.sentinel.engine.device.PostureCheckState
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.network.DnsPolicyAction
import com.example.sentinel.engine.network.DnsPolicyDecision
import com.example.sentinel.feature.deviceaudit.DeviceAuditScreen
import com.example.sentinel.feature.deviceaudit.DeviceAuditViewModel
import com.example.sentinel.feature.diagnostics.DiagnosticsViewModel
import com.example.sentinel.feature.diagnostics.OperationDetailScreen
import com.example.sentinel.feature.filesleuth.FileAnalysisDetailScreen
import com.example.sentinel.feature.filesleuth.FileSleuthViewModel
import com.example.sentinel.feature.filesleuth.FileStringsFullScreen
import com.example.sentinel.feature.netwatch.NetWatchScreen
import com.example.sentinel.feature.netwatch.NetWatchViewModel
import com.example.sentinel.platform.connectivity.AndroidConnectivityInspector
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * Stage B Robolectric Compose tests verifying Progressive Disclosure across
 * FileSleuth, FileStringsFullScreen, Device Security, NetWatch, and OperationDetail.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], qualifiers = "w412dp-h915dp-xxhdpi")
class ProgressiveDisclosureUiTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val fixedClock = object : SentinelClock {
        override fun nowUtcMs(): Long = 1_770_000_000_000L
    }

    private fun sampleEvent(analysisId: String, ts: Long) = SecurityEvent(
        id = "evt-$analysisId",
        type = "FILE_ANALYSIS_COMPLETED",
        sourceModule = SourceModule.FILE,
        occurredAtUtcMs = ts,
        lastOccurredAtUtcMs = ts,
        recordedAtUtcMs = ts,
        occurrenceCount = 1,
        severity = Severity.INFO,
        confidence = Confidence.HIGH,
        summary = "File analysis completed",
        entityKind = "FILE_ANALYSIS",
        entityRef = analysisId,
        mode = EventMode.MANUAL,
        alertState = AlertState.NONE,
        dedupeKey = null
    )

    @Test
    fun fileAnalysisDetail_collapsesCoverageDetailsByDefaultAndExpandsOnDemand() {
        val container = SentinelAppContainer(context)
        try {
            val analysisId = "pd-file-1"
            val sample = FileSample(
                id = "sample-pd-1",
                sha256 = "1".repeat(64),
                sha1 = "2".repeat(40),
                md5 = "3".repeat(32),
                sizeBytes = 4096L,
                detectedType = FileType.ZIP,
                signatureLabel = "ZIP archive",
                magicHexPreview = "50 4B 03 04",
                detectionConfidence = Confidence.HIGH,
                declaredMime = "application/zip",
                firstOriginalName = "bundle.zip",
                origin = "SAF_PICKER",
                importedAtUtcMs = fixedClock.nowUtcMs(),
                storedPath = null,
                storedUntilUtcMs = null,
                pinned = false
            )
            val record = FileAnalysisRecord(
                id = analysisId,
                sample = sample,
                engineVersion = "1.0.0",
                rulesetVersion = "generic-v1",
                isolationMode = IsolationMode.RESTRICTED_GENERIC,
                status = AnalysisStatus.COMPLETE,
                verdict = Verdict.NOT_FLAGGED,
                findings = emptyList(),
                checksRun = listOf("SHA-256 streaming digest", "Magic-byte inspection"),
                checksNotRun = listOf("Full recursive archive unpacking"),
                limitsHit = emptyList(),
                stageTimingsMs = mapOf("HASH_SHA256" to 4L),
                startedAtUtcMs = fixedClock.nowUtcMs(),
                completedAtUtcMs = fixedClock.nowUtcMs() + 10L
            )
            runBlocking {
                container.fileAnalysisRepository.saveAnalysisBundle(record, sampleEvent(analysisId, fixedClock.nowUtcMs()))
            }
            val vm = container.fileSleuthViewModelFactory().create(FileSleuthViewModel::class.java)

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    FileAnalysisDetailScreen(
                        analysisId = analysisId,
                        viewModel = vm,
                        onNavigateBack = {},
                        onOpenAllStrings = {}
                    )
                }
            }

            composeRule.waitUntil(5_000) {
                composeRule.onAllNodesWithText("bundle.zip").fetchSemanticsNodes().isNotEmpty()
            }

            // Raw internal enum must not leak into consumer copy
            composeRule.onNodeWithText("RESTRICTED_GENERIC", substring = true).assertDoesNotExist()

            // Coverage details start collapsed and expand on click
            composeRule.onNodeWithTag("file_detail_list")
                .performScrollToNode(hasTestTag("file_coverage_details_toggle"))
            composeRule.onNodeWithText("Full recursive archive unpacking").assertDoesNotExist()

            composeRule.onNodeWithTag("file_coverage_details_toggle").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("file_detail_list")
                .performScrollToNode(hasText("Full recursive archive unpacking", substring = true))
            composeRule.onNodeWithText("Full recursive archive unpacking", substring = true).assertIsDisplayed()
        } finally {
            container.database.close()
        }
    }

    @Test
    fun fileStringsFullScreen_filtersSearchesAndPaginatesExtractedStrings() {
        val container = SentinelAppContainer(context)
        try {
            val payload = buildString {
                for (idx in 1..80) {
                    if (idx == 42) {
                        append("https://special-endpoint.example/api\u0000")
                    } else {
                        append("sample_string_entry_${idx.toString().padStart(3, '0')}\u0000")
                    }
                }
            }.toByteArray(Charsets.US_ASCII)

            val quarantineDir = File(context.noBackupFilesDir, "quarantine").apply { mkdirs() }
            val sampleFile = File(quarantineDir, "strings_test_sample.bin").apply { writeBytes(payload) }
            val relativePath = sampleFile.name

            val analysisId = "strings-test-1"
            val record = FileAnalysisRecord(
                id = analysisId,
                sample = FileSample(
                    id = "sample-s1",
                    sha256 = "4".repeat(64),
                    sha1 = "5".repeat(40),
                    md5 = "6".repeat(32),
                    sizeBytes = payload.size.toLong(),
                    detectedType = FileType.UNKNOWN_BINARY,
                    signatureLabel = "Binary blob",
                    magicHexPreview = "73 61 6D 70",
                    detectionConfidence = Confidence.LOW,
                    declaredMime = "application/octet-stream",
                    firstOriginalName = "strings_test_sample.bin",
                    origin = "SAF_PICKER",
                    importedAtUtcMs = fixedClock.nowUtcMs(),
                    storedPath = relativePath,
                    storedUntilUtcMs = fixedClock.nowUtcMs() + 86_400_000L,
                    pinned = false
                ),
                engineVersion = "1.0.0",
                rulesetVersion = "generic-v1",
                isolationMode = IsolationMode.RESTRICTED_GENERIC,
                status = AnalysisStatus.COMPLETE,
                verdict = Verdict.NOT_FLAGGED,
                findings = emptyList(),
                checksRun = listOf("SHA-256"),
                checksNotRun = emptyList(),
                limitsHit = emptyList(),
                stageTimingsMs = emptyMap(),
                startedAtUtcMs = fixedClock.nowUtcMs(),
                completedAtUtcMs = fixedClock.nowUtcMs() + 10L
            )
            runBlocking {
                container.fileAnalysisRepository.saveAnalysisBundle(record, sampleEvent(analysisId, fixedClock.nowUtcMs()))
            }

            val vm = container.fileSleuthViewModelFactory().create(FileSleuthViewModel::class.java)
            vm.loadWorkbench(record)

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    FileStringsFullScreen(
                        analysisId = analysisId,
                        viewModel = vm,
                        onNavigateBack = {}
                    )
                }
            }

            composeRule.waitUntil(5_000) {
                org.robolectric.shadows.ShadowLooper.idleMainLooper()
                vm.workbenchStates.value[analysisId]?.snapshot != null
            }

            composeRule.onNodeWithTag("file_strings_full_screen").assertIsDisplayed()
            // Pagination button present for > 50 items
            composeRule.onNodeWithTag("strings_full_list")
                .performScrollToNode(hasTestTag("strings_full_load_more_button"))
            composeRule.onNodeWithTag("strings_full_load_more_button").assertIsDisplayed()

            // Search narrows down to exact string
            composeRule.onNodeWithTag("strings_full_list")
                .performScrollToNode(hasTestTag("strings_full_search"))
            composeRule.onNodeWithTag("strings_full_search").performTextInput("special-endpoint")
            composeRule.waitForIdle()
            composeRule.onAllNodesWithText("https://special-endpoint.example/api").onFirst().assertIsDisplayed()
            sampleFile.delete()
        } finally {
            container.database.close()
        }
    }

    @Test
    fun deviceAuditScreen_collapsesChartsAndPostureByDefaultAndExpandsOnClick() {
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val repo = RoomDeviceAuditRepository(db)
            val dispatchers = DefaultDispatcherProvider()
            val fakeInspector = object : DevicePackageInspector {
                override suspend fun inspectDevice(): DeviceInspectionInput = DeviceInspectionInput(
                    completeness = InventoryCompleteness.PARTIAL,
                    completenessReason = "Launcher-visible apps only (Android 11+ visibility)",
                    androidVersion = "13",
                    apiLevel = 33,
                    securityPatch = "2026-08-05",
                    screenLockSecure = true,
                    biometricStatus = "Enrolled",
                    postureChecks = listOf(
                        DevicePostureCheck(
                            id = "screen_lock",
                            title = "Screen lock",
                            valueLabel = "Enabled",
                            state = PostureCheckState.PASS,
                            explanation = "Secure lock enabled."
                        )
                    ),
                    apps = listOf(
                        AppSnapshot(
                            packageName = "com.example.sideload",
                            appName = "Sideload Test",
                            versionName = "1.0",
                            versionCode = 1L,
                            isSystemApp = false,
                            targetSdk = 33,
                            minSdk = 26,
                            installedAtUtcMs = fixedClock.nowUtcMs(),
                            updatedAtUtcMs = fixedClock.nowUtcMs(),
                            installerPackage = null,
                            signingCertSha256 = "a".repeat(64),
                            isDebuggable = true,
                            permissions = listOf(
                                AppPermissionSnapshot(
                                    permissionName = "android.permission.CAMERA",
                                    category = PermissionCategory.CAMERA,
                                    requested = true,
                                    granted = true,
                                    isSensitive = true
                                )
                            ),
                            specialAccess = emptyList()
                        )
                    )
                )
            }

            val runAudit = RunDeviceAuditUseCase(fakeInspector, repo, fixedClock, dispatchers)
            runBlocking { runAudit() }
            val vm = DeviceAuditViewModel(
                runDeviceAudit = runAudit,
                observeLatestAudit = ObserveLatestDeviceAuditUseCase(repo),
                observeAuditHistory = ObserveDeviceAuditHistoryUseCase(repo),
                repository = repo
            )

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    DeviceAuditScreen(
                        viewModel = vm,
                        onOpenAppDetail = { _, _ -> },
                        onNavigateBack = {}
                    )
                }
            }

            composeRule.waitUntil(5_000) {
                org.robolectric.shadows.ShadowLooper.idleMainLooper()
                vm.uiState.value.activeAudit != null
            }
            composeRule.waitForIdle()

            // Breakdowns and posture sections start collapsed
            composeRule.onNodeWithTag("device_audit_screen")
                .performScrollToNode(hasTestTag("device_breakdowns_toggle"))
            composeRule.onNodeWithText("Visible app composition").assertDoesNotExist()
            composeRule.onNodeWithTag("device_breakdowns_toggle").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("device_audit_screen")
                .performScrollToNode(hasText("Visible app composition"))
            composeRule.onNodeWithText("Visible app composition").assertIsDisplayed()

            composeRule.onNodeWithTag("device_audit_screen")
                .performScrollToNode(hasTestTag("device_posture_toggle"))
            composeRule.onNodeWithText("Secure lock enabled.").assertDoesNotExist()
            composeRule.onNodeWithTag("device_posture_toggle").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("device_audit_screen")
                .performScrollToNode(hasText("Secure lock enabled."))
            composeRule.onNodeWithText("Secure lock enabled.").assertIsDisplayed()
        } finally {
            db.close()
        }
    }

    @Test
    fun diagnosticsAndOperationDetail_progressiveDisclosureWorksEndToEnd() {
        val container = SentinelAppContainer(context)
        try {
            val opId = runBlocking {
                val handle = container.diagnosticsRepository.startOperation(
                    operationType = OperationType.FILE_ANALYSIS,
                    sourceModule = SourceModule.FILE,
                    trigger = OperationTrigger.USER_ACTION,
                    subjectKind = "FILE_SAMPLE",
                    subjectId = "s-diag-1",
                    summaryCode = "FILE_STARTED",
                    summaryText = "File analysis started"
                )
                container.diagnosticsRepository.log(
                    level = DiagnosticLogLevel.INFO,
                    component = "filesleuth.test",
                    code = "UNIQUE_DIAG_SEARCH_TOKEN",
                    message = "Diagnostic trace line for progressive disclosure search",
                    operationId = handle.operationId,
                    traceId = handle.traceId
                )
                container.diagnosticsRepository.completeOperation(
                    handle = handle,
                    summaryCode = "FILE_DONE",
                    summaryText = "File check completed"
                )
                handle.operationId
            }

            val diagVm = container.diagnosticsViewModelFactory().create(DiagnosticsViewModel::class.java)

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    OperationDetailScreen(
                        operationId = opId,
                        viewModel = diagVm,
                        onNavigateBack = {}
                    )
                }
            }

            composeRule.waitUntil(5_000) {
                composeRule.onAllNodesWithText("File check completed").fetchSemanticsNodes().isNotEmpty()
            }

            // Technical metadata starts collapsed and expands on click
            composeRule.onNodeWithTag("operation_detail_list")
                .performScrollToNode(hasTestTag("op_metadata_toggle"))
            composeRule.onNodeWithText("Trace ID").assertDoesNotExist()
            composeRule.onNodeWithTag("op_metadata_toggle").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("operation_detail_list")
                .performScrollToNode(hasText("Trace ID"))
            composeRule.onNodeWithText("Trace ID").assertIsDisplayed()
        } finally {
            container.database.close()
        }
    }

    @Test
    fun netWatchScreen_recentDnsLogStartsCollapsedAndFiltersOnSearch() {
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val dispatchers = DefaultDispatcherProvider()
            val repo = RoomNetWatchRepository(db)
            runBlocking {
                repo.recordDnsPolicyEvaluation(
                    id = "obs-pd-1",
                    decision = DnsPolicyDecision(
                        normalizedDomain = "alpha-check.example",
                        action = DnsPolicyAction.ALLOW,
                        matchedRule = null,
                        reason = "Allowed"
                    ),
                    qtype = 1,
                    observedAtUtcMs = fixedClock.nowUtcMs(),
                    modeLabel = "Offline policy check"
                )
                repo.recordDnsPolicyEvaluation(
                    id = "obs-pd-2",
                    decision = DnsPolicyDecision(
                        normalizedDomain = "zebra-blocked.example",
                        action = DnsPolicyAction.BLOCK_USER_LIST,
                        matchedRule = "zebra-blocked.example",
                        reason = "Blocked"
                    ),
                    qtype = 1,
                    observedAtUtcMs = fixedClock.nowUtcMs() + 1000L,
                    modeLabel = "Offline policy check"
                )
            }

            val vm = NetWatchViewModel(
                refreshNetworkOverview = RefreshNetworkOverviewUseCase(
                    connectivityInspector = AndroidConnectivityInspector(context, fixedClock),
                    repository = repo,
                    dispatchers = dispatchers
                ),
                addSecurityBlockedDomain = AddSecurityBlockedDomainUseCase(repo, fixedClock, dispatchers),
                removeSecurityBlockedDomain = RemoveSecurityBlockedDomainUseCase(repo, dispatchers),
                evaluateDnsPolicy = EvaluateDnsPolicyUseCase(repo, fixedClock, dispatchers),
                repository = repo
            )

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    NetWatchScreen(viewModel = vm)
                }
            }

            composeRule.waitUntil(5_000) {
                org.robolectric.shadows.ShadowLooper.idleMainLooper()
                vm.uiState.value.recentObservations.size >= 2
            }

            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_recent_log_toggle"))
            // Collapsed by default -> search box not visible yet
            composeRule.onNodeWithTag("netwatch_recent_log_search").assertDoesNotExist()

            // Expand and search
            composeRule.onNodeWithTag("netwatch_recent_log_toggle").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("netwatch_recent_log_search").assertIsDisplayed()
            composeRule.onNodeWithTag("netwatch_recent_log_search").performTextInput("zebra-blocked")
            composeRule.waitForIdle()
            assertTrue(vm.uiState.value.recentObservations.any { it.domain == "zebra-blocked.example" })
            composeRule.onAllNodesWithText("zebra-blocked.example").onFirst().assertIsDisplayed()
        } finally {
            db.close()
        }
    }
}
