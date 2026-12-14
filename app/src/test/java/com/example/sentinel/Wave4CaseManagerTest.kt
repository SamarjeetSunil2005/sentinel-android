package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.FileAnalysisEntity
import com.example.sentinel.data.local.db.entity.FileSampleEntity
import com.example.sentinel.data.repository.RoomCaseRepository
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.QuarantineDirStatus
import com.example.sentinel.domain.usecase.ExportCaseReportUseCase
import com.example.sentinel.engine.cases.CaseAttachmentResult
import com.example.sentinel.engine.cases.CaseEvidenceDraft
import com.example.sentinel.engine.cases.CaseEvidenceSnapshotBuilder
import com.example.sentinel.engine.cases.CaseExportFormat
import com.example.sentinel.engine.cases.CaseItemKind
import com.example.sentinel.engine.cases.CaseLifecycleValidator
import com.example.sentinel.engine.cases.CaseReportExporter
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.model.CaseStatus
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.feature.cases.CaseDetailScreen
import com.example.sentinel.feature.cases.CaseDetailViewModel
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp")
class Wave4CaseManagerTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var db: SentinelDatabase
    private lateinit var repo: RoomCaseRepository
    private lateinit var clock: SentinelClock
    private lateinit var dispatchers: DispatcherProvider

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .setQueryExecutor { it.run() }
            .setTransactionExecutor { it.run() }
            .build()
        var now = 1_700_100_000_000L
        clock = object : SentinelClock {
            override fun nowUtcMs(): Long = ++now
            override fun monotonicNanos(): Long = now * 1_000_000L
        }
        dispatchers = object : DispatcherProvider {
            override val io: CoroutineDispatcher = Dispatchers.IO
            override val default: CoroutineDispatcher = Dispatchers.Default
            override val main: CoroutineDispatcher = Dispatchers.Main
        }
        repo = RoomCaseRepository(db, clock)
    }

    @After
    fun tearDown() {
        db.close()
    }

    @Test
    fun createAttachDedupePinAndSurviveSourceDeletion() = runBlocking {
        // Seed a real file_sample + file_analysis row
        val sampleId = "sample_1"
        val analysisId = "analysis_1"
        db.fileSleuthDao().insertSample(
            FileSampleEntity(
                id = sampleId,
                sha256 = "a".repeat(64),
                sha1 = "b".repeat(40),
                md5 = "c".repeat(32),
                sizeBytes = 2048L,
                detectedType = "APK",
                signatureLabel = "Android Package",
                magicHexPreview = "50 4B 03 04",
                detectionConfidence = "HIGH",
                declaredMime = "application/vnd.android.package-archive",
                firstOriginalName = "invoice.apk",
                origin = "SAF_PICKER",
                importedAtUtcMs = 1_000L,
                storedPath = "quarantine/sample_1",
                storedUntilUtcMs = 2_000_000_000_000L,
                pinned = false
            )
        )
        db.fileSleuthDao().insertAnalysis(
            FileAnalysisEntity(
                id = analysisId,
                sampleId = sampleId,
                startedAtUtcMs = 1_000L,
                completedAtUtcMs = 1_500L,
                status = "COMPLETED",
                verdict = "SUSPICIOUS",
                isolationMode = "RESTRICTED_GENERIC",
                engineVersion = "1.0",
                rulesetVersion = "none",
                checksRunJoined = "HASH",
                checksNotRunJoined = "",
                limitsHitJson = "[]",
                stageTimingsJson = "{}",
                reportJson = "{}"
            )
        )

        val draft = CaseEvidenceDraft(
            itemKind = CaseItemKind.FILE_ANALYSIS,
            itemId = analysisId,
            title = "invoice.apk",
            verdictLabel = "Needs review",
            severity = Severity.HIGH,
            summaryText = "Suspicious APK metadata",
            observedAtUtcMs = 1_500L,
            metadata = mapOf(
                "sha256" to "a".repeat(64),
                "password" to "MUST_NOT_LEAK",
                "stored_path" to "/data/user/0/secret"
            )
        )

        val created = repo.createCase("Suspicious APK", Severity.HIGH, "Investigating invoice", draft)
        assertTrue(created is Outcome.Success)
        val caseId = (created as Outcome.Success).value.id

        // Sample must now be pinned against retention expiry
        val pinnedSample = db.fileSleuthDao().findSampleBySha256("a".repeat(64))
        assertNotNull(pinnedSample)
        assertTrue(pinnedSample!!.pinned)

        // Duplicate attachment returns AlreadyAttached cleanly
        val dup = repo.attachItemToCase(caseId, draft)
        assertTrue(dup is Outcome.Success)
        assertTrue((dup as Outcome.Success).value is CaseAttachmentResult.AlreadyAttached)

        // Sensitive metadata keys stripped from immutable snapshot
        val detailBeforeDelete = repo.getCaseDetail(caseId)!!
        assertEquals(1, detailBeforeDelete.items.size)
        val itemBefore = detailBeforeDelete.items.first()
        assertTrue(itemBefore.sourceStillExists)
        assertEquals("a".repeat(64), itemBefore.snapshot.metadata["sha256"])
        assertNull(itemBefore.snapshot.metadata["password"])
        assertNull(itemBefore.snapshot.metadata["stored_path"])

        // Deleting the source file_sample cascades file_analyses, yet immutable case snapshot survives!
        db.fileSleuthDao().deleteSampleById(sampleId)
        val detailAfterDelete = repo.getCaseDetail(caseId)!!
        assertEquals(1, detailAfterDelete.items.size)
        val itemAfter = detailAfterDelete.items.first()
        assertFalse(itemAfter.sourceStillExists)
        assertEquals("invoice.apk", itemAfter.snapshot.title)
        assertEquals("a".repeat(64), itemAfter.snapshot.metadata["sha256"])
    }

    @Test
    fun removeItemFromCase_preservesOriginalRecord_andAppendOnlyNotesPreserveCorrections() = runBlocking {
        val sampleId = "sample_2"
        val analysisId = "analysis_2"
        db.fileSleuthDao().insertSample(
            FileSampleEntity(
                id = sampleId,
                sha256 = "d".repeat(64),
                sha1 = "e".repeat(40),
                md5 = "f".repeat(32),
                sizeBytes = 512L,
                detectedType = "PDF",
                signatureLabel = "PDF Document",
                magicHexPreview = "25 50 44 46",
                detectionConfidence = "HIGH",
                declaredMime = "application/pdf",
                firstOriginalName = "keepme.pdf",
                origin = "SAF_PICKER",
                importedAtUtcMs = 2_000L,
                storedPath = null,
                storedUntilUtcMs = null,
                pinned = false
            )
        )
        db.fileSleuthDao().insertAnalysis(
            FileAnalysisEntity(
                id = analysisId,
                sampleId = sampleId,
                startedAtUtcMs = 2_000L,
                completedAtUtcMs = 2_100L,
                status = "COMPLETED",
                verdict = "NOT_FLAGGED",
                isolationMode = "RESTRICTED_GENERIC",
                engineVersion = "1.0",
                rulesetVersion = "none",
                checksRunJoined = "HASH",
                checksNotRunJoined = "",
                limitsHitJson = "[]",
                stageTimingsJson = "{}",
                reportJson = "{}"
            )
        )

        val draft = CaseEvidenceDraft(
            itemKind = CaseItemKind.FILE_ANALYSIS,
            itemId = analysisId,
            title = "keepme.pdf",
            verdictLabel = "No issues found",
            severity = Severity.INFO,
            summaryText = "Clean PDF",
            observedAtUtcMs = 2_100L
        )
        val caseId = (repo.createCase("PDF review", Severity.LOW, null, draft) as Outcome.Success).value.id
        val itemRowId = repo.getCaseDetail(caseId)!!.items.first().id

        // Remove item link from case -> original file_analyses row MUST still exist
        val removed = repo.removeItemFromCase(caseId, itemRowId)
        assertTrue(removed is Outcome.Success && removed.value)
        assertEquals(0, repo.getCaseDetail(caseId)!!.items.size)
        assertEquals(1, db.caseDao().countFileAnalysisById(analysisId))

        // Append-only note + correction chain
        val note1 = (repo.appendNote(caseId, "Initial triage: looks suspicious") as Outcome.Success).value
        val note2 = (repo.appendNote(caseId, "Correction: verified legitimate vendor PDF", supersedesNoteId = note1.id) as Outcome.Success).value

        val detail = repo.getCaseDetail(caseId)!!
        assertEquals(2, detail.notes.size)
        assertEquals(1, detail.activeNotes.size)
        assertTrue(detail.notes.first { it.id == note1.id }.isSuperseded)
        assertFalse(detail.notes.first { it.id == note2.id }.isSuperseded)
        assertEquals(note1.id, detail.notes.first { it.id == note2.id }.supersedesNoteId)
    }

    @Test
    fun lifecycleTransitions_andXssSafeRedactedExports() = runBlocking {
        // Validate lifecycle rules directly
        assertTrue(CaseLifecycleValidator.validateTransition(CaseStatus.OPEN, CaseStatus.ARCHIVED) is CaseLifecycleValidator.ValidationResult.Invalid)
        assertTrue(CaseLifecycleValidator.validateTransition(CaseStatus.OPEN, CaseStatus.OPEN) is CaseLifecycleValidator.ValidationResult.Invalid)
        assertTrue(CaseLifecycleValidator.validateTransition(CaseStatus.OPEN, CaseStatus.CLOSED) is CaseLifecycleValidator.ValidationResult.Valid)
        assertTrue(CaseLifecycleValidator.validateTransition(CaseStatus.CLOSED, CaseStatus.OPEN) is CaseLifecycleValidator.ValidationResult.Valid)

        val xssDraft = CaseEvidenceDraft(
            itemKind = CaseItemKind.URL_SCAN,
            itemId = "url_1",
            title = "<script>alert('xss')</script> evil.test",
            verdictLabel = "Needs review",
            severity = Severity.HIGH,
            summaryText = "Redirected via https://alice:SuperSecret@evil.test/login?token=SECRET123&safe=1",
            observedAtUtcMs = 5_000L,
            metadata = mapOf(
                "normalized_url" to "https://bob:Hunter2@evil.test/cb?api_key=XYZ999&mode=view",
                "cookie" to "session=should_strip"
            )
        )
        val caseId = (repo.createCase(
            title = "Case <img src=x onerror=alert(1)>",
            severity = Severity.HIGH,
            summary = "Investigating <script>steal()</script>",
            initialItem = xssDraft
        ) as Outcome.Success).value.id

        // Valid transition chain: OPEN -> IN_PROGRESS -> CLOSED -> OPEN (reopen)
        assertTrue(repo.updateCaseStatus(caseId, CaseStatus.IN_PROGRESS) is Outcome.Success)
        assertTrue(repo.updateCaseStatus(caseId, CaseStatus.ARCHIVED) is Outcome.Failure)
        assertTrue(repo.updateCaseStatus(caseId, CaseStatus.CLOSED) is Outcome.Success)
        assertNotNull(repo.getCaseDetail(caseId)!!.closedAtUtcMs)
        assertTrue(repo.updateCaseStatus(caseId, CaseStatus.OPEN) is Outcome.Success)
        assertNull(repo.getCaseDetail(caseId)!!.closedAtUtcMs)

        repo.appendNote(caseId, "Note with <script>alert(2)</script> and https://u:p@host.test/?secret=TOP")

        val detail = repo.getCaseDetail(caseId)!!

        // HTML export: strictly escaped, zero raw <script> or onerror attributes, credentials redacted, strict CSP
        val html = CaseReportExporter.export(detail, CaseExportFormat.HTML, 9_000L, "1.0")
        assertFalse(html.contains("<script>", ignoreCase = true))
        assertFalse(html.contains("<img src=", ignoreCase = true))
        assertTrue(html.contains("&lt;script&gt;"))
        assertTrue(html.contains("default-src 'none'"))
        assertFalse(html.contains("SuperSecret"))
        assertFalse(html.contains("SECRET123"))
        assertFalse(html.contains("Hunter2"))
        assertFalse(html.contains("XYZ999"))
        assertFalse(html.contains("should_strip"))

        // JSON & Markdown also redact credentials
        val json = CaseReportExporter.export(detail, CaseExportFormat.JSON, 9_000L, "1.0")
        assertFalse(json.contains("SuperSecret"))
        assertFalse(json.contains("SECRET123"))
        assertFalse(json.contains("Hunter2"))
        assertFalse(json.contains("XYZ999"))
        assertTrue(json.contains("redacted", ignoreCase = true))

        val md = CaseReportExporter.export(detail, CaseExportFormat.MARKDOWN, 9_000L, "1.0")
        assertFalse(md.contains("<script>"))
        assertFalse(md.contains("SuperSecret"))
    }

    @Test
    fun caseDetailScreen_statusTransitionNoteCorrectionAndExportUiFlow() {
        val caseId = runBlocking {
            (repo.createCase(
                title = "Phishing SMS Investigation",
                severity = Severity.HIGH,
                summary = "Checking suspicious shortened URL",
                initialItem = CaseEvidenceDraft(
                    itemKind = CaseItemKind.URL_SCAN,
                    itemId = "scan_ui_1",
                    title = "Link: bit.ly",
                    verdictLabel = "Needs review",
                    severity = Severity.MEDIUM,
                    summaryText = "Shortened link to unknown domain.",
                    observedAtUtcMs = 5_000L
                )
            ) as Outcome.Success).value.id
        }

        val fakeBridge = object : DiagnosticsPlatformBridge {
            override val appVersion: String = "1.0-test"
            override val androidVersion: String = "15"
            override val apiLevel: Int = 35
            override val deviceManufacturerModel: String = "TestPhone"
            override val environmentLabel: String = "JVM_ROBOLECTRIC_TEST"
            override fun inspectQuarantineDirectory() = QuarantineDirStatus(true, true, 0, 0L)
            override suspend fun runQuarantineIoSelfTest() = true to "ok"
            override suspend fun runDataStoreSelfTest() = true to "ok"
            override fun getDatabaseFileSizeBytes(): Long = 1024L
            override suspend fun writeExportFileForShare(fileName: String, content: String): String =
                "content://com.example.sentinel.fileprovider/exports/$fileName"
            override fun clearCachedExports(): Int = 0
        }

        val vm = CaseDetailViewModel(
            caseRepository = repo,
            exportCaseReport = ExportCaseReportUseCase(repo, fakeBridge, clock, dispatchers)
        )

        composeRule.setContent {
            SentinelTheme {
                CaseDetailScreen(
                    caseId = caseId,
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        composeRule.waitUntil(timeoutMillis = 5_000) {
            ShadowLooper.idleMainLooper()
            vm.uiState.value.detail != null
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("case_overview_card").assertIsDisplayed()

        // Transition status to In progress
        composeRule.onNodeWithTag("case_status_chip_in_progress").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            ShadowLooper.idleMainLooper()
            vm.uiState.value.detail?.summary?.status == CaseStatus.IN_PROGRESS
        }

        // Add an investigator note
        composeRule.onNodeWithTag("case_note_input").performScrollTo().performTextInput("Confirmed phishing lure")
        composeRule.onNodeWithTag("save_case_note_button").performScrollTo().performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            ShadowLooper.idleMainLooper()
            vm.uiState.value.detail?.notes?.size == 1
        }

        // Export HTML report
        composeRule.onNodeWithTag("case_detail_list")
            .performScrollToNode(hasTestTag("case_export_card"))
        composeRule.onNodeWithTag("export_case_html_button").performClick()
        composeRule.waitUntil(timeoutMillis = 5_000) {
            ShadowLooper.idleMainLooper()
            vm.uiState.value.lastExport?.format == CaseExportFormat.HTML
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("case_detail_list")
            .performScrollToNode(hasTestTag("share_exported_case_button"))
        composeRule.onNodeWithTag("share_exported_case_button").assertIsDisplayed()
        assertFalse(vm.uiState.value.lastExport!!.content.contains("<script>"))
    }
}
