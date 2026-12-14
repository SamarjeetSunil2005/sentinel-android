package com.example.sentinel

import android.content.Context
import androidx.activity.ComponentActivity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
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
import com.example.sentinel.data.local.db.entity.CaseEntity
import com.example.sentinel.data.local.db.entity.CaseItemEntity
import com.example.sentinel.data.local.db.entity.FileSampleEntity
import com.example.sentinel.data.repository.LocalMaintenanceRepository
import com.example.sentinel.data.repository.RoomAuditLogRepository
import com.example.sentinel.data.repository.RoomDiagnosticsRepository
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.FileImportTelemetry
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.OperationFilter
import com.example.sentinel.domain.repository.QuarantineDirStatus
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.BuildDiagnosticExportUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.RunRetentionCleanupUseCase
import com.example.sentinel.domain.usecase.RunSelfTestUseCase
import com.example.sentinel.domain.usecase.VerifyAuditChainUseCase
import com.example.sentinel.domain.usecase.WipeAllDataUseCase
import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.AuditChainStatus
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticExportFormat
import com.example.sentinel.engine.diagnostics.DiagnosticExportOptions
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.DiagnosticReportFormatter
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.SelfTestCheckStatus
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.file.EntropyAnalysisResult
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.HexPage
import com.example.sentinel.engine.file.StringsExtractionResult
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.LimitKind
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.feature.diagnostics.DiagnosticsScreen
import com.example.sentinel.feature.diagnostics.DiagnosticsViewModel
import com.example.sentinel.feature.diagnostics.OperationDetailScreen
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ObservabilityAndDiagnosticsTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<ComponentActivity>()

    private lateinit var context: Context
    private lateinit var db: SentinelDatabase
    private lateinit var tempDir: File
    private lateinit var clock: MutableTestClock
    private lateinit var settingsRepo: InMemorySettingsRepo
    private lateinit var sampleStore: FakeSampleStore
    private lateinit var bridge: FakePlatformBridge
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
        tempDir = File(context.cacheDir, "sentinel_obs_test_${System.nanoTime()}").apply { mkdirs() }
        clock = MutableTestClock(1_760_000_000_000L)
        settingsRepo = InMemorySettingsRepo()
        sampleStore = FakeSampleStore(tempDir)
        bridge = FakePlatformBridge(tempDir, settingsRepo)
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
    fun operationLifecycle_recordsOrderedStepsMonotonicDurationsAndStartupRecovery() = runTest {
        val handle = diagnosticsRepo.startOperation(
            operationType = OperationType.FILE_ANALYSIS,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            summaryText = "Test start"
        )
        val initial = diagnosticsRepo.observeOperationDetail(handle.operationId).first()
        assertNotNull(initial)
        assertEquals(OperationStatus.RUNNING, initial!!.run.status)

        val s1 = diagnosticsRepo.startStep(handle, "STAGE_ONE", "First stage")
        clock.advance(15L)
        diagnosticsRepo.completeStep(s1, bytesInput = 512L)

        val s2 = diagnosticsRepo.startStep(handle, "STAGE_TWO", "Second stage")
        clock.advance(25L)
        diagnosticsRepo.completeStep(s2, itemsEmitted = 2)

        diagnosticsRepo.completeOperation(
            handle = handle,
            summaryCode = "DONE",
            summaryText = "Completed cleanly",
            checksRunCount = 2
        )

        val done = diagnosticsRepo.observeOperationDetail(handle.operationId).first()!!
        assertEquals(OperationStatus.SUCCESS, done.run.status)
        assertTrue((done.run.durationMs ?: -1L) >= 40L)
        assertEquals(listOf(1, 2), done.steps.map { it.sequenceNo })
        assertTrue(done.steps.all { (it.durationMs ?: -1L) >= 0L })

        // Startup recovery marks dangling RUNNING operations as INTERRUPTED
        val dangling = diagnosticsRepo.startOperation(
            operationType = OperationType.DEVICE_AUDIT,
            sourceModule = SourceModule.DEVICE,
            trigger = OperationTrigger.USER_ACTION
        )
        clock.advance(500L)
        val recoveredCount = diagnosticsRepo.recoverInterruptedOperations()
        assertEquals(1, recoveredCount)

        val interrupted = diagnosticsRepo.observeOperationDetail(dangling.operationId).first()!!
        assertEquals(OperationStatus.INTERRUPTED, interrupted.run.status)
        assertEquals(DiagnosticErrorCatalog.OPERATION_INTERRUPTED, interrupted.run.summaryCode)
        assertTrue(interrupted.steps.any { it.stageCode == "PROCESS_ENDED_BEFORE_COMPLETION" })
    }

    @Test
    fun concurrentOperations_keepDistinctTraceIdsAndNeverCrossLinkSteps() = runTest {
        val results = (1..4).map { idx ->
            async {
                val h = diagnosticsRepo.startOperation(
                    operationType = OperationType.URL_ANALYSIS,
                    sourceModule = SourceModule.URL,
                    trigger = OperationTrigger.USER_ACTION,
                    summaryText = "Concurrent #$idx"
                )
                val step = diagnosticsRepo.startStep(h, "CHECK_$idx", "Stage $idx")
                diagnosticsRepo.completeStep(step)
                diagnosticsRepo.completeOperation(h, "OK_$idx", "Finished $idx", checksRunCount = 1)
                h
            }
        }.awaitAll()

        assertEquals(4, results.map { it.operationId }.toSet().size)
        assertEquals(4, results.map { it.traceId }.toSet().size)

        results.forEachIndexed { idx, handle ->
            val detail = diagnosticsRepo.observeOperationDetail(handle.operationId).first()!!
            assertEquals(1, detail.steps.size)
            assertEquals("CHECK_${idx + 1}", detail.steps.single().stageCode)
            assertEquals(handle.operationId, detail.steps.single().operationId)
        }
    }

    @Test
    fun fileSleuthTrace_recordsAllStagesPersistsStageTimingsAndLinksAnalysis() = runTest {
        val useCase = ImportAndAnalyzeFileUseCase(
            sampleStore = sampleStore,
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            clock = clock,
            dispatchers = dispatchers,
            operationRecorder = diagnosticsRepo
        )
        val outcome = useCase("content://com.android.providers.downloads.documents/document/42")
        assertTrue(outcome is Outcome.Success)
        val record = (outcome as Outcome.Success).value

        // Persisted stage_timings_json must be real and non-empty
        val loaded = fileRepo.observeAnalysisById(record.id).first()!!
        assertTrue("stageTimingsMs must be persisted", loaded.stageTimingsMs.isNotEmpty())
        assertTrue(loaded.stageTimingsMs.containsKey("HASH_SHA256"))
        assertTrue(loaded.stageTimingsMs.containsKey("MAGIC_BYTE_IDENTIFICATION"))

        // Operation trace contains exact stages including explicit DEEP_FORMAT_PARSING skip
        val ops = diagnosticsRepo.observeOperations(OperationFilter(operationType = OperationType.FILE_ANALYSIS)).first()
        assertEquals(1, ops.size)
        val detail = diagnosticsRepo.observeOperationDetail(ops.single().id).first()!!
        assertEquals(OperationStatus.SUCCESS, detail.run.status)
        assertEquals("FILE_ANALYSIS", detail.run.resultRefKind)
        assertEquals(record.id, detail.run.resultRefId)

        val stageCodes = detail.steps.map { it.stageCode }
        assertEquals(
            listOf(
                "OPERATION_CREATED",
                "SOURCE_OPEN",
                "SOURCE_METADATA_READ",
                "IMPORT_LIMIT_CHECK",
                "QUARANTINE_COPY",
                "HASH_SHA256",
                "HASH_SHA1",
                "HASH_MD5",
                "MAGIC_BYTE_IDENTIFICATION",
                "DECLARED_TYPE_COMPARISON",
                "FINDING_EVALUATION",
                "VERDICT_CALCULATION",
                "DEEP_FORMAT_PARSING",
                "ROOM_PERSISTENCE",
                "OPERATION_COMPLETE"
            ),
            stageCodes
        )
        val deepStep = detail.steps.first { it.stageCode == "DEEP_FORMAT_PARSING" }
        assertEquals(StepStatus.SKIPPED, deepStep.status)
        assertEquals("NOT_IMPLEMENTED_REQUIRES_ISOLATED_POC_0_2", deepStep.skipReasonCode)
    }

    @Test
    fun fileSleuthFailureAndCancellation_recordExactStageAndCleanupTempFile() = runTest {
        val useCase = ImportAndAnalyzeFileUseCase(
            sampleStore = sampleStore,
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            clock = clock,
            dispatchers = dispatchers,
            operationRecorder = diagnosticsRepo
        )

        // 1. Import limit failure
        sampleStore.nextImportFailure = DomainError.ImportSizeExceeded(
            limitHit = LimitHit(LimitKind.IMPORT_SIZE, 50L * 1024 * 1024, 60L * 1024 * 1024, "saf_precheck"),
            limitMiB = 50
        )
        val failOutcome = useCase("content://doc/oversized")
        assertTrue(failOutcome is Outcome.Failure)
        val failedOp = diagnosticsRepo.observeOperations().first().first()
        assertEquals(OperationStatus.FAILED, failedOp.status)
        assertEquals(DiagnosticErrorCatalog.FS_IMPORT_LIMIT_EXCEEDED, failedOp.summaryCode)
        assertEquals(1, failedOp.limitsHitCount)

        // 2. Cancellation rethrows CancellationException & records CANCELLED
        sampleStore.nextImportFailure = null
        sampleStore.throwCancelOnImport = true
        var caughtCancel = false
        try {
            useCase("content://doc/cancelled")
        } catch (_: CancellationException) {
            caughtCancel = true
        }
        assertTrue("CancellationException must be rethrown", caughtCancel)
        val cancelledOp = diagnosticsRepo.observeOperations().first().first()
        assertEquals(OperationStatus.CANCELLED, cancelledOp.status)
    }

    @Test
    fun auditLogHashChain_verifiesSequentialConcurrentTamperDetectionAndCompleteWipe() = runTest {
        // Sequential append
        auditRepo.append("USER", "IMPORT_CAP_UPDATED", "SETTINGS", "import_cap_mib", mapOf("cap" to 50))
        auditRepo.append("USER", "RETENTION_POLICY_UPDATED", "SETTINGS", "retention_days", mapOf("days" to 14))
        val validSeq = auditRepo.verifyChain()
        assertEquals(AuditChainStatus.VALID, validSeq.status)
        assertEquals(2, validSeq.checkedCount)

        // Concurrent appends serialize cleanly into one unbroken chain
        (1..6).map { i ->
            async {
                auditRepo.append("USER", "CONCURRENT_ACTION_$i", "TEST", "$i")
            }
        }.awaitAll()
        val validConcurrent = auditRepo.verifyChain()
        assertEquals(AuditChainStatus.VALID, validConcurrent.status)
        assertEquals(8, validConcurrent.checkedCount)

        // Tamper directly with row #3 in SQLite and verify detection
        db.openHelper.writableDatabase.execSQL(
            "UPDATE audit_log SET action = 'TAMPERED_ACTION' WHERE id = 3"
        )
        val broken = auditRepo.verifyChain()
        assertEquals(AuditChainStatus.BROKEN, broken.status)
        assertEquals(3L, broken.firstBrokenRecordId)
        assertNotEquals(broken.expectedHash, broken.actualHash)

        // Complete Wipe clears audit_log and diagnostic tables cleanly
        val wipeUseCase = WipeAllDataUseCase(
            maintenanceRepository = LocalMaintenanceRepository(db, sampleStore, settingsRepo),
            dispatchers = dispatchers
        )
        val wipeOutcome = wipeUseCase()
        assertTrue(wipeOutcome is Outcome.Success)
        assertEquals(AuditChainStatus.EMPTY, auditRepo.verifyChain().status)
        assertEquals(0, db.diagnosticsDao().countOperations())
        assertEquals(0, db.diagnosticsDao().countLogs())
    }

    @Test
    fun redactionAndRetention_stripSecretsAndPreserveCasePinnedItems() = runTest {
        // Privacy & secret redaction checks
        val sensitive = "Bearer sk-supersecret12345 api_key=abc9999 password=hunter2 " +
            "content://com.android.providers.downloads/doc/secret.pdf " +
            "/storage/emulated/0/Download/private.docx " +
            "https://bank.example/login?token=xyz&email=a@b.com " +
            "bssid=aa:bb:cc:dd:ee:ff"
        val clean = DiagnosticRedactor.sanitizeText(sensitive)
        assertFalse(clean.contains("sk-supersecret12345"))
        assertFalse(clean.contains("abc9999"))
        assertFalse(clean.contains("hunter2"))
        assertFalse(clean.contains("content://"))
        assertFalse(clean.contains("/storage/emulated"))
        assertFalse(clean.contains("token=xyz"))
        assertFalse(clean.contains("aa:bb:cc:dd:ee:ff"))

        // Retention preserves case-pinned samples while deleting expired unpinned files
        val expiredUnpinnedFile = File(tempDir, "expired_unpinned").apply { writeText("old") }
        val expiredPinnedFile = File(tempDir, "expired_pinned").apply { writeText("keep") }
        val now = clock.nowUtcMs()

        db.fileSleuthDao().insertSample(
            FileSampleEntity(
                id = "s-unpinned", sha256 = "1".repeat(64), sha1 = "1".repeat(40), md5 = "1".repeat(32),
                sizeBytes = 3, detectedType = "TXT", signatureLabel = "Text", magicHexPreview = "6f 6c 64",
                detectionConfidence = "LOW", declaredMime = "text/plain", firstOriginalName = "old.txt",
                origin = "SAF_PICKER", importedAtUtcMs = now - 900_000L, storedPath = "expired_unpinned",
                storedUntilUtcMs = now - 10_000L, pinned = false
            )
        )
        db.fileSleuthDao().insertSample(
            FileSampleEntity(
                id = "s-case-pinned", sha256 = "2".repeat(64), sha1 = "2".repeat(40), md5 = "2".repeat(32),
                sizeBytes = 4, detectedType = "TXT", signatureLabel = "Text", magicHexPreview = "6b 65 65 70",
                detectionConfidence = "LOW", declaredMime = "text/plain", firstOriginalName = "case.txt",
                origin = "SAF_PICKER", importedAtUtcMs = now - 900_000L, storedPath = "expired_pinned",
                storedUntilUtcMs = now - 10_000L, pinned = false
            )
        )
        // Pin s-case-pinned via case_items
        db.openHelper.writableDatabase.execSQL(
            "INSERT INTO cases (id, title, status, severity, summary, created_at_utc_ms, updated_at_utc_ms) " +
                "VALUES ('case-1', 'Investigation', 'OPEN', 'MEDIUM', 'Pinned evidence', $now, $now)"
        )
        db.openHelper.writableDatabase.execSQL(
            "INSERT INTO case_items (case_id, item_kind, item_id, added_at_utc_ms, snapshot_json) " +
                "VALUES ('case-1', 'FILE_SAMPLE', 's-case-pinned', $now, '{}')"
        )

        val cleanup = RunRetentionCleanupUseCase(diagnosticsRepo, auditRepo, dispatchers)
        val res = (cleanup(dryRun = false) as Outcome.Success).value
        assertEquals(1, res.expiredQuarantineFilesDeleted)
        assertFalse("Expired unpinned temp file must be deleted", expiredUnpinnedFile.exists())
        assertTrue("Case-pinned temp file must be preserved", expiredPinnedFile.exists())
    }

    @Test
    fun selfTestAndExport_reportHonestCapabilitiesAndRedactByDefault() = runTest {
        val capabilityInspector = FakeCapabilityInspector()
        val selfTestUseCase = RunSelfTestUseCase(
            diagnosticsRepository = diagnosticsRepo,
            auditLogRepository = auditRepo,
            capabilityInspector = capabilityInspector,
            platformBridge = bridge,
            clock = clock,
            dispatchers = dispatchers
        )

        val selfTestReport = (selfTestUseCase() as Outcome.Success).value
        assertEquals(SelfTestCheckStatus.PASS, selfTestReport.derivedStatus)

        // Hardcoded hash vectors and magic bytes pass
        assertEquals(
            SelfTestCheckStatus.PASS,
            selfTestReport.checks.first { it.checkCode == "HASH_VECTOR_VERIFICATION" }.status
        )
        assertEquals(
            SelfTestCheckStatus.PASS,
            selfTestReport.checks.first { it.checkCode == "MAGIC_BYTE_DETECTION" }.status
        )
        // Unverified / unimplemented hardware capabilities NEVER report PASS
        val vpnCheck = selfTestReport.checks.first { it.checkCode == "CAPABILITY_NETWATCH_DNS_VPN" }
        assertTrue(vpnCheck.status == SelfTestCheckStatus.NOT_TESTED || vpnCheck.status == SelfTestCheckStatus.UNAVAILABLE)
        val parserCheck = selfTestReport.checks.first { it.checkCode == "CAPABILITY_FILESLEUTH_ISOLATED_PARSERS" }
        assertEquals(SelfTestCheckStatus.UNAVAILABLE, parserCheck.status)

        // Run a real file check so export has a linked file analysis
        val fileUseCase = ImportAndAnalyzeFileUseCase(
            sampleStore = sampleStore,
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            clock = clock,
            dispatchers = dispatchers,
            operationRecorder = diagnosticsRepo
        )
        val fileRecord = (fileUseCase("content://doc/tax_return_2026.pdf") as Outcome.Success).value

        val exportUseCase = BuildDiagnosticExportUseCase(
            diagnosticsRepository = diagnosticsRepo,
            auditLogRepository = auditRepo,
            capabilityInspector = capabilityInspector,
            settingsRepository = settingsRepo,
            fileAnalysisRepository = fileRepo,
            platformBridge = bridge,
            clock = clock,
            dispatchers = dispatchers
        )

        // Default export redacts filename, full hash, and device model
        val defaultJson = (exportUseCase.buildPreview(
            DiagnosticExportOptions(format = DiagnosticExportFormat.JSON),
            selfTestReport
        ) as Outcome.Success).value
        assertEquals(DiagnosticReportFormatter.SCHEMA_VERSION, defaultJson.schemaVersion)
        assertFalse(defaultJson.content.contains("secret_statement.pdf"))
        assertFalse(defaultJson.content.contains(fileRecord.sample.sha256))
        assertFalse(defaultJson.content.contains("TestPhone X1"))

        // Opt-in export includes them only when explicitly enabled
        val optInTxt = (exportUseCase.buildPreview(
            DiagnosticExportOptions(
                format = DiagnosticExportFormat.TXT,
                includeDeviceDetails = true,
                includeFilenames = true,
                includeFullHashes = true
            ),
            selfTestReport
        ) as Outcome.Success).value
        assertTrue(optInTxt.content.contains("secret_statement.pdf"))
        assertTrue(optInTxt.content.contains(fileRecord.sample.sha256))
        assertTrue(optInTxt.content.contains("TestPhone X1"))
    }

    @Test
    fun diagnosticsUi_rendersTabsAuditChainSelfTestAndOperationTimeline() {
        val capabilityInspector = FakeCapabilityInspector()
        val vm = DiagnosticsViewModel(
            diagnosticsRepository = diagnosticsRepo,
            auditLogRepository = auditRepo,
            settingsRepository = settingsRepo,
            capabilityInspector = capabilityInspector,
            platformBridge = bridge,
            runSelfTestUseCase = RunSelfTestUseCase(diagnosticsRepo, auditRepo, capabilityInspector, bridge, clock, dispatchers),
            buildDiagnosticExportUseCase = BuildDiagnosticExportUseCase(
                diagnosticsRepo, auditRepo, capabilityInspector, settingsRepo, fileRepo, bridge, clock, dispatchers
            ),
            runRetentionCleanupUseCase = RunRetentionCleanupUseCase(diagnosticsRepo, auditRepo, dispatchers),
            verifyAuditChainUseCase = VerifyAuditChainUseCase(auditRepo, diagnosticsRepo, dispatchers),
            clock = clock
        )

        var openedOpId: String? = null
        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                DiagnosticsScreen(
                    viewModel = vm,
                    onOpenOperationDetail = { openedOpId = it },
                    onNavigateBack = {}
                )
            }
        }

        composeRule.onNodeWithTag("diagnostics_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("diag_tab_self_test").performClick()
        composeRule.onNodeWithTag("diag_run_selftest_button").performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("diag_selftest_summary_card").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("diag_selftest_list")
            .performScrollToNode(hasTestTag("diag_selftest_summary_card"))
        composeRule.onNodeWithTag("diag_selftest_summary_card").assertIsDisplayed()

        // Switch to Export tab and confirm preview renders with default redaction
        composeRule.onNodeWithTag("diag_tab_export").performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("diag_export_list").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("diag_export_list")
            .performScrollToNode(hasTestTag("diag_export_share_button"))
        composeRule.onNodeWithTag("diag_export_share_button").assertIsDisplayed()

        // Switch to Operations tab and confirm recorded self-test operation appears
        composeRule.onNodeWithTag("diag_tab_operations").performClick()
        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithText("Diagnostic self-test").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithText("Diagnostic self-test").performClick()
        assertNotNull("Clicking an operation should route to OperationDetailScreen", openedOpId)
    }

    @Test
    fun operationDetailScreen_displaysTimelineAndErrorDiagnosis() {
        val capabilityInspector = FakeCapabilityInspector()
        val vm = DiagnosticsViewModel(
            diagnosticsRepository = diagnosticsRepo,
            auditLogRepository = auditRepo,
            settingsRepository = settingsRepo,
            capabilityInspector = capabilityInspector,
            platformBridge = bridge,
            runSelfTestUseCase = RunSelfTestUseCase(diagnosticsRepo, auditRepo, capabilityInspector, bridge, clock, dispatchers),
            buildDiagnosticExportUseCase = BuildDiagnosticExportUseCase(
                diagnosticsRepo, auditRepo, capabilityInspector, settingsRepo, fileRepo, bridge, clock, dispatchers
            ),
            runRetentionCleanupUseCase = RunRetentionCleanupUseCase(diagnosticsRepo, auditRepo, dispatchers),
            verifyAuditChainUseCase = VerifyAuditChainUseCase(auditRepo, diagnosticsRepo, dispatchers),
            clock = clock
        )

        var opId = ""
        runTest {
            val h = diagnosticsRepo.startOperation(
                operationType = OperationType.FILE_ANALYSIS,
                sourceModule = SourceModule.FILE,
                trigger = OperationTrigger.USER_ACTION
            )
            opId = h.operationId
            val step = diagnosticsRepo.startStep(h, "IMPORT_LIMIT_CHECK", "Import size limit check")
            diagnosticsRepo.failStep(step, DiagnosticErrorCatalog.FS_IMPORT_LIMIT_EXCEEDED, limitCode = "IMPORT_SIZE")
            diagnosticsRepo.failOperation(
                h,
                DiagnosticErrorCatalog.FS_IMPORT_LIMIT_EXCEEDED,
                "File exceeded configured cap."
            )
        }

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                OperationDetailScreen(
                    operationId = opId,
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        composeRule.waitUntil(5_000) {
            composeRule.onAllNodesWithTag("operation_detail_list").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("operation_detail_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("operation_detail_list")
            .performScrollToNode(hasTestTag("op_error_diagnosis_card"))
        composeRule.onNodeWithTag("op_error_diagnosis_card").assertIsDisplayed()
        composeRule.onNodeWithTag("operation_detail_list")
            .performScrollToNode(hasTestTag("op_step_card_import_limit_check"))
        composeRule.onNodeWithTag("op_step_card_import_limit_check").assertIsDisplayed()
    }

    @Test
    fun retentionCleanup_preservesUnbrokenAuditHashChainWhenNewerRowsExistAndPrunesWhenAllExpired() = runTest {
        val dayMs = 86_400_000L
        // Record 1 at T0
        auditRepo.append("USER", "INITIAL_ACTION", "SETTINGS", "k1")
        // Advance 400 days and append Record 2 chained to Record 1
        clock.advance(400L * dayMs)
        auditRepo.append("USER", "RECENT_ACTION", "SETTINGS", "k2")

        assertEquals(AuditChainStatus.VALID, auditRepo.verifyChain().status)
        assertEquals(2, auditRepo.verifyChain().checkedCount)

        // Dry-run and actual pruning with 365-day retention MUST NOT delete prefix Record 1 while Record 2 is retained
        val dry = diagnosticsRepo.pruneExpiredRecords(dryRun = true, auditLogRetentionDays = 365)
        assertEquals("Dry-run must not propose prefix-deleting an active audit chain", 0, dry.auditLogsPruned)

        val actual = diagnosticsRepo.pruneExpiredRecords(dryRun = false, auditLogRetentionDays = 365)
        assertEquals("Actual prune must preserve unbroken audit hash chain", 0, actual.auditLogsPruned)
        val afterMixed = auditRepo.verifyChain()
        assertEquals("Audit chain must remain VALID after mixed-age retention cleanup", AuditChainStatus.VALID, afterMixed.status)
        assertEquals(2, afterMixed.checkedCount)

        // Advance another 400 days so ALL audit records are older than 365 days -> whole-chain prune is valid
        clock.advance(400L * dayMs)
        val dryAll = diagnosticsRepo.pruneExpiredRecords(dryRun = true, auditLogRetentionDays = 365)
        assertEquals(2, dryAll.auditLogsPruned)

        val actualAll = diagnosticsRepo.pruneExpiredRecords(dryRun = false, auditLogRetentionDays = 365)
        assertEquals(2, actualAll.auditLogsPruned)
        assertEquals(AuditChainStatus.EMPTY, auditRepo.verifyChain().status)
    }

    @Test
    fun completeWipe_clearsCachedDiagnosticExportsAndBuildPreviewRethrowsCancellation() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val exportDir = File(tempDir, "diagnostics_exports")
        val realBridge = com.example.sentinel.platform.diagnostics.AndroidDiagnosticsPlatformBridge(
            context = context,
            settingsRepository = settingsRepo,
            quarantineRootDir = tempDir,
            exportRootDir = exportDir
        )

        val uri = realBridge.writeExportFileForShare("../traversal_test.json", "{\"status\":\"ok\"}")
        assertNotNull(uri)
        val exportFilesBefore = exportDir.listFiles()?.filter { it.isFile }.orEmpty()
        assertEquals("Export file must be written inside sandboxed exportDir", 1, exportFilesBefore.size)

        // Complete Wipe MUST delete cached diagnostic exports in addition to Room, quarantine, and DataStore
        val wipeUseCase = WipeAllDataUseCase(
            maintenanceRepository = LocalMaintenanceRepository(db, sampleStore, settingsRepo, realBridge),
            dispatchers = dispatchers
        )
        val wipeOutcome = wipeUseCase()
        assertTrue(wipeOutcome is Outcome.Success)
        val exportFilesAfter = exportDir.listFiles()?.filter { it.isFile }.orEmpty()
        assertEquals("Complete Wipe must remove cached diagnostic export files", 0, exportFilesAfter.size)

        // BuildDiagnosticExportUseCase.buildPreview MUST rethrow CancellationException rather than wrapping Failure
        val cancellingSettings = object : SettingsRepository by settingsRepo {
            override val settings: Flow<AppSettings> = kotlinx.coroutines.flow.flow {
                throw CancellationException("caller cancelled")
            }
        }
        val exportUseCase = BuildDiagnosticExportUseCase(
            diagnosticsRepository = diagnosticsRepo,
            auditLogRepository = auditRepo,
            capabilityInspector = FakeCapabilityInspector(),
            settingsRepository = cancellingSettings,
            fileAnalysisRepository = fileRepo,
            platformBridge = realBridge,
            clock = clock,
            dispatchers = dispatchers
        )
        var rethrown = false
        try {
            exportUseCase.buildPreview(DiagnosticExportOptions(), latestSelfTest = null)
        } catch (_: CancellationException) {
            rethrown = true
        }
        assertTrue("buildPreview must rethrow CancellationException", rethrown)
    }

    private class MutableTestClock(private var utcMs: Long) : SentinelClock {
        private var monoNanos: Long = 10_000_000_000L
        override fun nowUtcMs(): Long = utcMs
        override fun monotonicNanos(): Long = monoNanos
        fun advance(ms: Long) {
            utcMs += ms
            monoNanos += ms * 1_000_000L
        }
    }

    private class InMemorySettingsRepo : SettingsRepository {
        private val state = MutableStateFlow(AppSettings())
        override val settings: Flow<AppSettings> = state
        override suspend fun setImportCapMiB(capMiB: Int) {
            state.value = state.value.copy(importCapMiB = capMiB)
        }
        override suspend fun setQuarantineRetentionDays(days: Int) {
            state.value = state.value.copy(quarantineRetentionDays = days)
        }
        override suspend fun setThemePreference(preference: ThemePreference) {
            state.value = state.value.copy(themePreference = preference)
        }
        override suspend fun setDebugLoggingEnabled(enabled: Boolean) {
            state.value = state.value.copy(debugLoggingEnabled = enabled)
        }
        override suspend fun runDiagnosticProbe(): Boolean = true
        override suspend fun resetToDefaults() {
            state.value = AppSettings()
        }
    }

    private class FakeSampleStore(private val root: File) : SampleQuarantineStore {
        var nextImportFailure: DomainError? = null
        var throwCancelOnImport: Boolean = false

        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> {
            if (throwCancelOnImport) throw CancellationException("User cancelled")
            nextImportFailure?.let { return Outcome.Failure(it) }
            val pdfBytes = "%PDF-1.7\nhello world\n".toByteArray(Charsets.US_ASCII)
            val fileName = "q_${System.nanoTime()}"
            File(root, fileName).writeBytes(pdfBytes)
            return Outcome.Success(
                ImportedSampleData(
                    quarantineRelativePath = fileName,
                    originalFileName = "secret_statement.pdf",
                    declaredMime = "application/pdf",
                    sizeBytes = pdfBytes.size.toLong(),
                    sha256 = "f".repeat(64),
                    sha1 = "e".repeat(40),
                    md5 = "d".repeat(32),
                    headerBytes = pdfBytes,
                    importTelemetry = FileImportTelemetry(
                        sourceOpenDurationMs = 2L,
                        metadataReadDurationMs = 1L,
                        importLimitCheckDurationMs = 0L,
                        quarantineCopyDurationMs = 3L,
                        sha256DurationMs = 1L,
                        sha1DurationMs = 1L,
                        md5DurationMs = 1L
                    )
                )
            )
        }

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean {
            val f = File(root, relativePath)
            return if (f.exists()) f.delete() else false
        }

        override suspend fun deleteAllQuarantineFiles(): Int {
            val files = root.listFiles()?.filter { it.isFile }.orEmpty()
            files.forEach { it.delete() }
            return files.size
        }

        override fun quarantineFileExists(relativePath: String): Boolean = File(root, relativePath).exists()

        override suspend fun readHexPage(relativePath: String, offset: Long, pageSize: Int): Outcome<HexPage> =
            Outcome.Failure(DomainError.NotFound("unused"))

        override suspend fun extractStrings(relativePath: String, minLength: Int, maxStrings: Int): Outcome<StringsExtractionResult> =
            Outcome.Failure(DomainError.NotFound("unused"))

        override suspend fun analyzeEntropy(relativePath: String, detectedType: FileType): Outcome<EntropyAnalysisResult> =
            Outcome.Failure(DomainError.NotFound("unused"))
    }

    private class FakePlatformBridge(
        private val root: File,
        private val settingsRepo: SettingsRepository
    ) : DiagnosticsPlatformBridge {
        override val appVersion: String = "1.0.0-test"
        override val environmentLabel: String = "test_jvm"
        override val androidVersion: String = "15"
        override val apiLevel: Int = 35
        override val deviceManufacturerModel: String = "TestPhone X1"

        override fun inspectQuarantineDirectory(): QuarantineDirStatus {
            val files = root.listFiles()?.filter { it.isFile }.orEmpty()
            return QuarantineDirStatus(root.exists(), root.canWrite(), files.size, files.sumOf { it.length() })
        }

        override suspend fun runQuarantineIoSelfTest(): Pair<Boolean, String> =
            true to "Quarantine write/read/delete probe passed."

        override suspend fun runDataStoreSelfTest(): Pair<Boolean, String> =
            settingsRepo.runDiagnosticProbe() to "DataStore probe passed."

        override fun getDatabaseFileSizeBytes(): Long = 4096L

        override suspend fun writeExportFileForShare(fileName: String, content: String): String {
            val f = File(root, fileName)
            f.writeText(content)
            return "content://test.provider/diagnostics/$fileName"
        }
    }

    private class FakeCapabilityInspector : CapabilityInspector {
        override fun inspectCurrentCapabilities(): List<CapabilityStatus> = listOf(
            CapabilityStatus("filesleuth_generic", "File checking", SourceModule.FILE, CapabilityState.AVAILABLE, "Available offline."),
            CapabilityStatus("filesleuth_isolated_parsers", "Deep format parsing", SourceModule.FILE, CapabilityState.UNAVAILABLE, "Requires isolated-process PoC-0.2."),
            CapabilityStatus("netwatch_dns_vpn", "Live VPN DNS monitor", SourceModule.NETWORK, CapabilityState.CONDITIONAL, "Requires physical-device PoC-0.3."),
            CapabilityStatus("phishlens_camera_qr", "Live camera QR", SourceModule.URL, CapabilityState.CONDITIONAL, "Requires physical-device PoC-0.5.")
        )
    }
}
