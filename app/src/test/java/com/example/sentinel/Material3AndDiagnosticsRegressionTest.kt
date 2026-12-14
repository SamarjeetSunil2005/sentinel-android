package com.example.sentinel

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.repository.RoomAuditLogRepository
import com.example.sentinel.data.repository.RoomDiagnosticsRepository
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.di.SentinelAppContainer
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.QuarantineDirStatus
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.BuildDiagnosticExportUseCase
import com.example.sentinel.domain.usecase.DeleteFileSampleUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.InspectFileWorkbenchUseCase
import com.example.sentinel.domain.usecase.RunRetentionCleanupUseCase
import com.example.sentinel.domain.usecase.RunSelfTestUseCase
import com.example.sentinel.domain.usecase.VerifyAuditChainUseCase
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.file.EntropyAnalysisResult
import com.example.sentinel.engine.file.EntropyAnalyzer
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.HexFormatter
import com.example.sentinel.engine.file.HexPage
import com.example.sentinel.engine.file.LayeredFileClassification
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.file.StringEncoding
import com.example.sentinel.engine.file.StringQuality
import com.example.sentinel.engine.file.StringsExtractionResult
import com.example.sentinel.engine.file.StringsExtractor
import com.example.sentinel.engine.file.StructureValidationState
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.feature.diagnostics.DiagnosticsScreen
import com.example.sentinel.feature.diagnostics.DiagnosticsViewModel
import com.example.sentinel.feature.filesleuth.FileAnalysisDetailScreen
import com.example.sentinel.feature.filesleuth.FileSleuthViewModel
import com.example.sentinel.feature.netwatch.NetWatchScreen
import com.example.sentinel.feature.netwatch.NetWatchViewModel
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.File
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class Material3AndDiagnosticsRegressionTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<ComponentActivity>()

    private lateinit var context: Context
    private lateinit var db: SentinelDatabase
    private lateinit var tempDir: File
    private lateinit var clock: TestClock
    private lateinit var settingsRepo: TestSettingsRepo
    private lateinit var sampleStore: LocalTestSampleStore
    private lateinit var bridge: TestPlatformBridge
    private lateinit var diagnosticsRepo: RoomDiagnosticsRepository
    private lateinit var auditRepo: RoomAuditLogRepository
    private lateinit var fileRepo: RoomFileAnalysisRepository
    private lateinit var dispatchers: DispatcherProvider

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        tempDir = File(context.cacheDir, "sentinel_m3_reg_${System.nanoTime()}").apply { mkdirs() }
        clock = TestClock(1_760_000_000_000L)
        settingsRepo = TestSettingsRepo()
        sampleStore = LocalTestSampleStore(tempDir)
        bridge = TestPlatformBridge(tempDir, settingsRepo)
        dispatchers = object : DispatcherProvider {
            override val main: CoroutineDispatcher = Dispatchers.Unconfined
            override val io: CoroutineDispatcher = Dispatchers.Unconfined
            override val default: CoroutineDispatcher = Dispatchers.Unconfined
        }
        diagnosticsRepo = RoomDiagnosticsRepository(
            database = db,
            clock = clock,
            dispatchers = dispatchers,
            platformBridge = bridge,
            settingsRepository = settingsRepo,
            sampleStore = sampleStore
        )
        auditRepo = RoomAuditLogRepository(db, clock, dispatchers)
        fileRepo = RoomFileAnalysisRepository(db, sampleStore)
    }

    @After
    fun tearDown() {
        db.close()
        tempDir.deleteRecursively()
    }

    @Test
    fun stringsExtractor_strictUtf8RejectsCompressedGarbageAndKeepsValidStringsWithOffsets() {
        val prefixNoise = byteArrayOf(
            0x80.toByte(), 0xFF.toByte(), 0xFE.toByte(), 0xC0.toByte(), 0xAF.toByte(),
            0xE2.toByte(), 0x28.toByte(), 0xA1.toByte(), 0x00, 0x00
        )
        val asciiTarget = "META-INF/MANIFEST.MF".toByteArray(StandardCharsets.US_ASCII)
        val zeroSep = byteArrayOf(0x00, 0x00, 0x00, 0x00)
        val utf16Target = "https://updates.example.org/release".toByteArray(StandardCharsets.UTF_16LE)
        val payload = prefixNoise + asciiTarget + zeroSep + utf16Target + byteArrayOf(0x00, 0x00)

        val result = StringsExtractor.extract(
            input = ByteArrayInputStream(payload),
            totalFileBytes = payload.size.toLong(),
            minLength = 4,
            maxStrings = 500
        )

        val manifestMatch = result.strings.firstOrNull { it.value == "META-INF/MANIFEST.MF" }
        assertTrue("Expected valid ASCII string META-INF/MANIFEST.MF", manifestMatch != null)
        assertEquals(prefixNoise.size.toLong(), manifestMatch!!.offset)
        assertEquals(StringQuality.HIGH_CONFIDENCE, manifestMatch.quality)
        assertEquals(StringEncoding.ASCII, manifestMatch.encoding)

        val utf16Match = result.strings.firstOrNull { it.value == "https://updates.example.org/release" }
        assertTrue("Expected valid UTF-16LE URL string", utf16Match != null)
        assertEquals((prefixNoise.size + asciiTarget.size + zeroSep.size).toLong(), utf16Match!!.offset)
        assertEquals(StringQuality.HIGH_CONFIDENCE, utf16Match.quality)
        assertEquals(StringEncoding.UTF_16_LE, utf16Match.encoding)

        assertFalse(
            "No extracted string may contain Unicode replacement character",
            result.strings.any { it.value.contains('\uFFFD') }
        )
        assertFalse(result.truncatedByStringCap)
        assertEquals(null, result.limitCode)
    }

    @Test
    fun workbenchUseCase_whenStringCapReached_recordsPartialStageAndMatchingOperationLimitCount() = runTest {
        val content = (1..520).joinToString("\u0000") { i -> "com.example.package.item_$i" }
            .toByteArray(StandardCharsets.US_ASCII)
        val relPath = "many_strings.bin"
        File(tempDir, relPath).writeBytes(content)

        val record = FileAnalysisRecord(
            id = "wb-cap-test-1",
            sample = FileSample(
                id = "wb-sample-1",
                sha256 = "1".repeat(64),
                sha1 = "2".repeat(40),
                md5 = "3".repeat(32),
                sizeBytes = content.size.toLong(),
                detectedType = FileType.UNKNOWN_BINARY,
                signatureLabel = "Binary",
                magicHexPreview = "63 6F 6D 2E",
                detectionConfidence = Confidence.LOW,
                declaredMime = "application/octet-stream",
                firstOriginalName = "many_strings.bin",
                origin = "SAF_PICKER",
                importedAtUtcMs = clock.nowUtcMs(),
                storedPath = relPath,
                storedUntilUtcMs = clock.nowUtcMs() + 86_400_000L,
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
            startedAtUtcMs = clock.nowUtcMs(),
            completedAtUtcMs = clock.nowUtcMs()
        )

        val workbench = InspectFileWorkbenchUseCase(
            sampleStore = sampleStore,
            fileRepository = fileRepo,
            clock = clock,
            dispatchers = dispatchers,
            operationRecorder = diagnosticsRepo
        )
        val outcome = workbench(record = record, minStringLength = 4)
        assertTrue(outcome is Outcome.Success)
        val snapshot = (outcome as Outcome.Success).value
        assertTrue(snapshot.stringsResult.truncatedByStringCap)
        assertEquals("MAX_STRINGS_REACHED", snapshot.stringsResult.limitCode)
        assertEquals(StringsExtractor.DEFAULT_MAX_STRINGS, snapshot.stringsResult.strings.size)

        val ops = diagnosticsRepo.observeOperations().first()
        val wbOp = ops.first { it.operationType == OperationType.FILE_WORKBENCH }
        assertEquals(OperationStatus.PARTIAL, wbOp.status)
        assertEquals(1, wbOp.limitsHitCount)

        val detail = diagnosticsRepo.observeOperationDetail(wbOp.id).first()!!
        val step = detail.steps.first { it.stageCode == "STRINGS_EXTRACTION" }
        assertEquals(StepStatus.PARTIAL, step.status)
        assertEquals("MAX_STRINGS_REACHED", step.limitCode)
    }

    @Test
    fun diagnosticsScreen_showsHonestSelfTestZeroLogsAuditWordingAndExportReviewDialog() = runTest {
        auditRepo.append("USER", "THEME_CHANGED", "SETTINGS", "theme")
        auditRepo.append("USER", "IMPORT_CAP_CHANGED", "SETTINGS", "cap")

        val capInspector = TestCapabilityInspector()
        val vm = DiagnosticsViewModel(
            diagnosticsRepository = diagnosticsRepo,
            auditLogRepository = auditRepo,
            settingsRepository = settingsRepo,
            capabilityInspector = capInspector,
            platformBridge = bridge,
            runSelfTestUseCase = RunSelfTestUseCase(diagnosticsRepo, auditRepo, capInspector, bridge, clock, dispatchers),
            buildDiagnosticExportUseCase = BuildDiagnosticExportUseCase(
                diagnosticsRepo, auditRepo, capInspector, settingsRepo, fileRepo, bridge, clock, dispatchers
            ),
            runRetentionCleanupUseCase = RunRetentionCleanupUseCase(diagnosticsRepo, auditRepo, dispatchers),
            verifyAuditChainUseCase = VerifyAuditChainUseCase(auditRepo, diagnosticsRepo, dispatchers),
            clock = clock
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                DiagnosticsScreen(
                    viewModel = vm,
                    onOpenOperationDetail = {},
                    onNavigateBack = {}
                )
            }
        }

        // Single TopAppBar + 8 subsystem status cards including truthful self-test & audit chain wording
        composeRule.onNodeWithTag("diagnostics_back_button").assertIsDisplayed()
        composeRule.onNodeWithTag("diag_overview_list")
            .performScrollToNode(hasTestTag("diag_status_card_self_test"))
        composeRule.onNodeWithText("Self-test has not been run", substring = true).assertIsDisplayed()

        composeRule.onNodeWithTag("diag_overview_list")
            .performScrollToNode(hasTestTag("diag_audit_card"))
        composeRule.onNodeWithText(
            "Local audit-chain verification passed for 2 records.",
            substring = true
        ).assertIsDisplayed()

        // Logs tab: 10 filter categories present and honest empty state
        composeRule.onNodeWithTag("diag_tab_logs").performClick()
        composeRule.onNodeWithTag("diag_log_cat_all").assertIsDisplayed()
        composeRule.onNodeWithTag("diag_log_cat_errors").assertIsDisplayed()
        composeRule.onNodeWithText("No diagnostic errors recorded").assertIsDisplayed()

        // Export tab: tapping share opens mandatory Export Review dialog first
        composeRule.onNodeWithTag("diag_tab_export").performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("diag_export_list").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("diag_export_list")
            .performScrollToNode(hasTestTag("diag_export_share_button"))
        composeRule.onNodeWithTag("diag_export_share_button").performClick()
        composeRule.onNodeWithTag("diag_export_review_dialog").assertIsDisplayed()
        composeRule.onNodeWithTag("diag_export_confirm_share_button").assertIsDisplayed()
    }

    @Test
    fun netWatchScreen_displaysThreeSeparateExplicitProtectionStatesAndSingleTopBar() {
        val container = SentinelAppContainer(context)
        val vm = NetWatchViewModel(
            refreshNetworkOverview = container.refreshNetworkOverviewUseCase,
            addSecurityBlockedDomain = container.addSecurityBlockedDomainUseCase,
            removeSecurityBlockedDomain = container.removeSecurityBlockedDomainUseCase,
            evaluateDnsPolicy = container.evaluateDnsPolicyUseCase,
            repository = container.netWatchRepository
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                NetWatchScreen(
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        // Single SubScreen TopAppBar present (no duplicate PageHeader)
        composeRule.onNodeWithTag("netwatch_back_button").assertIsDisplayed()
        composeRule.onNodeWithText("Network & DNS protection").assertDoesNotExist()

        // Explicit 3-line protection status
        composeRule.onNodeWithTag("netwatch_screen")
            .performScrollToNode(hasTestTag("netwatch_vpn_gate_card"))
        composeRule.onNodeWithText("Connectivity overview").assertIsDisplayed()
        composeRule.onNodeWithText("Not verified (awaiting physical-device PoC-0.3)").assertIsDisplayed()
        composeRule.onNodeWithText("Inactive").assertIsDisplayed()

        container.database.close()
    }

    @Test
    fun fileAnalysisDetail_apkCandidatePersistsLayeredClassificationAndShowsCoverageWithoutSafeClaim() = runTest {
        val layered = LayeredFileClassification(
            containerFormat = FileType.ZIP,
            declaredExtension = "apk",
            packageFormat = PackageFormat.APK_CANDIDATE,
            structureValidation = StructureValidationState.NOT_RUN,
            signatureStatus = SignatureStatus.NOT_CHECKED,
            summaryNote = "ZIP container with .apk extension; APK structure and signature were not checked."
        )
        val record = FileAnalysisRecord(
            id = "apk-candidate-1",
            sample = FileSample(
                id = "sample-apk-1",
                sha256 = "a".repeat(64),
                sha1 = "b".repeat(40),
                md5 = "c".repeat(32),
                sizeBytes = 12_345_678L,
                detectedType = FileType.APK_ARCHIVE,
                signatureLabel = "ZIP archive (APK header marker — structure unverified)",
                magicHexPreview = "50 4B 03 04",
                detectionConfidence = Confidence.HIGH,
                declaredMime = "application/vnd.android.package-archive",
                firstOriginalName = "SmartTube_beta_32.93_universal.apk",
                origin = "SAF_PICKER",
                importedAtUtcMs = clock.nowUtcMs(),
                storedPath = null,
                storedUntilUtcMs = null,
                pinned = false
            ),
            engineVersion = "1.0.0",
            rulesetVersion = "generic-v1",
            isolationMode = IsolationMode.RESTRICTED_GENERIC,
            status = AnalysisStatus.COMPLETE,
            verdict = Verdict.NOT_FLAGGED,
            findings = emptyList(),
            checksRun = listOf("SHA-256 / SHA-1 / MD5 streaming digest", "ZIP container magic-byte inspection"),
            checksNotRun = listOf("APK structural validation", "APK signing certificate verification"),
            limitsHit = emptyList(),
            stageTimingsMs = mapOf("HASH_SHA256" to 12L),
            startedAtUtcMs = clock.nowUtcMs(),
            completedAtUtcMs = clock.nowUtcMs(),
            layeredClassification = layered
        )

        // Round-trip through Room v5 persistence to verify lossless JSON encoding/decoding
        fileRepo.saveAnalysisBundle(
            record = record,
            securityEvent = SecurityEvent(
                id = "evt-apk-1",
                type = "FILE_ANALYZED",
                sourceModule = SourceModule.FILE,
                occurredAtUtcMs = clock.nowUtcMs(),
                lastOccurredAtUtcMs = clock.nowUtcMs(),
                recordedAtUtcMs = clock.nowUtcMs(),
                occurrenceCount = 1,
                severity = Severity.INFO,
                confidence = Confidence.HIGH,
                summary = "SmartTube_beta_32.93_universal.apk checked",
                entityKind = "FILE_ANALYSIS",
                entityRef = record.id,
                mode = com.example.sentinel.engine.model.EventMode.IMPORTED,
                alertState = AlertState.NONE,
                dedupeKey = null
            )
        )
        val reloaded = fileRepo.observeAnalysisById(record.id).first()!!
        assertEquals(PackageFormat.APK_CANDIDATE, reloaded.effectiveLayeredClassification().packageFormat)
        assertEquals(StructureValidationState.NOT_RUN, reloaded.effectiveLayeredClassification().structureValidation)
        assertEquals(SignatureStatus.NOT_CHECKED, reloaded.effectiveLayeredClassification().signatureStatus)

        val vm = FileSleuthViewModel(
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            importAndAnalyzeFile = ImportAndAnalyzeFileUseCase(sampleStore, fileRepo, settingsRepo, clock, dispatchers),
            deleteFileSample = DeleteFileSampleUseCase(sampleStore, fileRepo, dispatchers),
            inspectFileWorkbench = InspectFileWorkbenchUseCase(sampleStore, fileRepo, clock, dispatchers)
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                FileAnalysisDetailScreen(
                    analysisId = record.id,
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        // Honest basic-check verdict & disclaimer
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("file_detail_list").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("No warning found in the basic checks.").assertIsDisplayed()
        composeRule.onNodeWithText(
            "These results do not prove the file is safe. Only the listed checks were completed.",
            substring = true
        ).assertIsDisplayed()

        // Coverage panel visible without expanding hidden accordions
        composeRule.onNodeWithTag("file_detail_list")
            .performScrollToNode(hasTestTag("file_coverage_panel"))
        composeRule.onNodeWithTag("file_coverage_panel").assertIsDisplayed()
        composeRule.onNodeWithText("A skipped check is not a passed check.", substring = true).assertIsDisplayed()

        // Explicit separate Container / Extension / APK structure / Signature rows
        composeRule.onNodeWithTag("file_detail_list")
            .performScrollToNode(hasText("Container format"))
        composeRule.onNodeWithText("ZIP archive").assertIsDisplayed()
        composeRule.onNodeWithText(".apk").assertIsDisplayed()
        composeRule.onNodeWithText("Not verified (isolated parser required)").assertIsDisplayed()
        composeRule.onNodeWithText("Not checked").assertIsDisplayed()
    }

    private class TestClock(private var utcMs: Long) : SentinelClock {
        private var mono: Long = 10_000_000_000L
        override fun nowUtcMs(): Long = utcMs
        override fun monotonicNanos(): Long = mono
    }

    private class TestSettingsRepo : SettingsRepository {
        private val flow = MutableStateFlow(AppSettings())
        override val settings: Flow<AppSettings> = flow
        override suspend fun setImportCapMiB(capMiB: Int) { flow.value = flow.value.copy(importCapMiB = capMiB) }
        override suspend fun setQuarantineRetentionDays(days: Int) { flow.value = flow.value.copy(quarantineRetentionDays = days) }
        override suspend fun setThemePreference(preference: ThemePreference) { flow.value = flow.value.copy(themePreference = preference) }
        override suspend fun setDebugLoggingEnabled(enabled: Boolean) { flow.value = flow.value.copy(debugLoggingEnabled = enabled) }
        override suspend fun setDynamicColorEnabled(enabled: Boolean) { flow.value = flow.value.copy(dynamicColorEnabled = enabled) }
        override suspend fun resetToDefaults() { flow.value = AppSettings() }
    }

    private class LocalTestSampleStore(private val root: File) : SampleQuarantineStore {
        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> = Outcome.Failure(DomainError.NotFound("unused"))

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean = File(root, relativePath).delete()
        override suspend fun deleteAllQuarantineFiles(): Int = 0
        override fun quarantineFileExists(relativePath: String): Boolean = File(root, relativePath).exists()

        override suspend fun readHexPage(relativePath: String, offset: Long, pageSize: Int): Outcome<HexPage> {
            val f = File(root, relativePath)
            if (!f.exists()) return Outcome.Failure(DomainError.NotFound("missing"))
            val all = f.readBytes()
            val start = offset.toInt().coerceIn(0, all.size)
            val end = (start + pageSize).coerceAtMost(all.size)
            return Outcome.Success(
                HexFormatter.formatPage(
                    offset = offset,
                    totalFileSizeBytes = all.size.toLong(),
                    bytes = all.copyOfRange(start, end),
                    pageSize = pageSize
                )
            )
        }

        override suspend fun extractStrings(relativePath: String, minLength: Int, maxStrings: Int): Outcome<StringsExtractionResult> {
            val f = File(root, relativePath)
            if (!f.exists()) return Outcome.Failure(DomainError.NotFound("missing"))
            return f.inputStream().use {
                Outcome.Success(
                    StringsExtractor.extract(
                        input = it,
                        totalFileBytes = f.length(),
                        minLength = minLength,
                        maxStrings = maxStrings
                    )
                )
            }
        }

        override suspend fun analyzeEntropy(relativePath: String, detectedType: FileType): Outcome<EntropyAnalysisResult> {
            val f = File(root, relativePath)
            if (!f.exists()) return Outcome.Failure(DomainError.NotFound("missing"))
            return f.inputStream().use {
                Outcome.Success(
                    EntropyAnalyzer.analyze(
                        input = it,
                        totalFileBytes = f.length(),
                        detectedType = detectedType
                    )
                )
            }
        }
    }

    private class TestPlatformBridge(
        private val root: File,
        private val settingsRepo: SettingsRepository
    ) : DiagnosticsPlatformBridge {
        override val appVersion: String = "1.0.0-test"
        override val environmentLabel: String = "test_jvm"
        override val androidVersion: String = "15"
        override val apiLevel: Int = 35
        override val deviceManufacturerModel: String = "TestDevice"
        override fun inspectQuarantineDirectory(): QuarantineDirStatus =
            QuarantineDirStatus(root.exists(), root.canWrite(), 0, 0L)
        override suspend fun runQuarantineIoSelfTest(): Pair<Boolean, String> = true to "ok"
        override suspend fun runDataStoreSelfTest(): Pair<Boolean, String> = settingsRepo.runDiagnosticProbe() to "ok"
        override fun getDatabaseFileSizeBytes(): Long = 2048L
        override suspend fun writeExportFileForShare(fileName: String, content: String): String =
            "content://test/$fileName"
    }

    private class TestCapabilityInspector : CapabilityInspector {
        override fun inspectCurrentCapabilities(): List<CapabilityStatus> = listOf(
            CapabilityStatus("filesleuth_generic", "File checking", SourceModule.FILE, CapabilityState.AVAILABLE, "Available"),
            CapabilityStatus("filesleuth_isolated_parsers", "Deep format parsing", SourceModule.FILE, CapabilityState.UNAVAILABLE, "PoC-0.2"),
            CapabilityStatus("netwatch_dns_vpn", "Live VPN DNS", SourceModule.NETWORK, CapabilityState.CONDITIONAL, "PoC-0.3")
        )
    }
}
