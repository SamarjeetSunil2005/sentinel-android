package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.repository.RoomBatchScanRepository
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.FileImportTelemetry
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.BatchExecutionController
import com.example.sentinel.domain.usecase.DeleteFileSampleUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.PrepareBatchPlanUseCase
import com.example.sentinel.domain.usecase.RunBatchFileScanUseCase
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.file.BatchCandidateInput
import com.example.sentinel.engine.file.BatchExclusionReason
import com.example.sentinel.engine.file.BatchItemStatus
import com.example.sentinel.engine.file.BatchScanItemRecord
import com.example.sentinel.engine.file.BatchScanPolicy
import com.example.sentinel.engine.file.BatchScanRecord
import com.example.sentinel.engine.file.BatchScanStatus
import com.example.sentinel.feature.filesleuth.AnalyzeScreen
import com.example.sentinel.feature.filesleuth.FileSleuthViewModel
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp")
class Wave3BatchScanTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var db: SentinelDatabase
    private lateinit var batchRepo: RoomBatchScanRepository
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
        var now = 1_700_000_000_000L
        clock = object : SentinelClock {
            override fun nowUtcMs(): Long = ++now
            override fun monotonicNanos(): Long = now * 1_000_000L
        }
        dispatchers = object : DispatcherProvider {
            override val io: CoroutineDispatcher = Dispatchers.IO
            override val default: CoroutineDispatcher = Dispatchers.Default
            override val main: CoroutineDispatcher = Dispatchers.Main
        }
        batchRepo = RoomBatchScanRepository(db, clock)
    }

    @After
    fun tearDown() {
        db.close()
    }

    @Test
    fun batchPolicy_enforcesMaxFilesPerFileCapTotalBatchCapAndDeduplication() {
        val oneMiB = 1024L * 1024L
        val candidates = mutableListOf(
            BatchCandidateInput("content://doc/dup", "first.pdf", 10L * oneMiB, "application/pdf"),
            BatchCandidateInput("content://doc/dup", "first_dup.pdf", 10L * oneMiB, "application/pdf"),
            BatchCandidateInput("content://doc/too_big", "huge.bin", 60L * oneMiB, "application/octet-stream")
        )
        // Add 21 valid 10 MiB files -> first 19 more fit (total 20 files = 200 MiB <= 250 MiB), last 2 exceed MAX_BATCH_FILES
        for (i in 1..21) {
            candidates += BatchCandidateInput("content://doc/f$i", "file_$i.txt", 10L * oneMiB, "text/plain")
        }

        val plan = BatchScanPolicy.evaluateSelection(candidates, importCapMiB = 50)
        assertEquals(20, plan.includedCount)
        assertEquals(4, plan.excludedCount)
        assertEquals(BatchExclusionReason.DUPLICATE_URI, plan.items[1].exclusionReason)
        assertEquals(BatchExclusionReason.PER_FILE_SIZE_EXCEEDED, plan.items[2].exclusionReason)
        assertEquals(BatchExclusionReason.MAX_FILES_EXCEEDED, plan.items.last().exclusionReason)

        // Total batch byte cap (250 MiB) check with 50 MiB files (6 files = 300 MiB -> 6th excluded)
        val heavy = (1..6).map { i ->
            BatchCandidateInput("content://heavy/$i", "heavy_$i.bin", 50L * oneMiB, null)
        }
        val heavyPlan = BatchScanPolicy.evaluateSelection(heavy, importCapMiB = 50)
        assertEquals(5, heavyPlan.includedCount)
        assertEquals(1, heavyPlan.excludedCount)
        assertEquals(BatchExclusionReason.TOTAL_BATCH_BYTES_EXCEEDED, heavyPlan.items.last().exclusionReason)
    }

    @Test
    fun runBatchFileScan_handlesPartialFailureSkipAndRetryFailedItems() = runBlocking {
        val failOnce = mutableSetOf("content://test/flaky")
        val fakeStore = FakeBatchSampleStore(failUris = failOnce)
        val fileRepo = RoomFileAnalysisRepository(db, fakeStore)
        val settingsRepo = FakeSettingsRepo()
        val importUseCase = ImportAndAnalyzeFileUseCase(
            sampleStore = fakeStore,
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            clock = clock,
            dispatchers = dispatchers
        )
        val runner = RunBatchFileScanUseCase(
            importAndAnalyzeFile = importUseCase,
            batchRepository = batchRepo,
            clock = clock,
            dispatchers = dispatchers
        )

        val candidates = listOf(
            BatchCandidateInput("content://test/ok1", "report.pdf", 128L, "application/pdf"),
            BatchCandidateInput("content://test/flaky", "flaky.bin", 64L, "application/octet-stream"),
            BatchCandidateInput("content://test/ok2", "notes.txt", 64L, "text/plain")
        )
        val controller = BatchExecutionController()
        val outcome = runner.runNewBatch(candidates, controller)
        assertTrue(outcome is Outcome.Success)
        val batch = (outcome as Outcome.Success).value
        assertEquals(BatchScanStatus.PARTIAL, batch.status)
        assertEquals(2, batch.completedCount)
        assertEquals(1, batch.failedCount)
        assertEquals(BatchItemStatus.COMPLETED, batch.items[0].status)
        assertNotNull(batch.items[0].analysisId)
        assertEquals(BatchItemStatus.FAILED, batch.items[1].status)
        assertEquals(BatchItemStatus.COMPLETED, batch.items[2].status)

        // Now resolve the transient failure and retry ONLY failed items
        failOnce.clear()
        val retryOutcome = runner.retryFailedItems(batch.id, BatchExecutionController())
        assertTrue(retryOutcome is Outcome.Success)
        val retried = (retryOutcome as Outcome.Success).value
        assertEquals(BatchScanStatus.COMPLETED, retried.status)
        assertEquals(3, retried.completedCount)
        assertEquals(0, retried.failedCount)
        assertTrue(retried.items.all { it.status == BatchItemStatus.COMPLETED && it.analysisId != null })
    }

    @Test
    fun batchScanRepository_recoversInterruptedBatchesOnProcessRestart() = runBlocking {
        val unfinished = BatchScanRecord(
            id = "batch_interrupted_1",
            startedAtUtcMs = 1_000L,
            completedAtUtcMs = null,
            status = BatchScanStatus.RUNNING,
            totalCount = 2,
            completedCount = 1,
            failedCount = 0,
            skippedCount = 0,
            cancelledCount = 0,
            flaggedCount = 0,
            totalBytesProcessed = 512L,
            operationId = null,
            items = listOf(
                BatchScanItemRecord(
                    id = "item_1",
                    batchId = "batch_interrupted_1",
                    sequenceNo = 1,
                    uriString = "content://a",
                    displayName = "done.pdf",
                    declaredSizeBytes = 512L,
                    status = BatchItemStatus.COMPLETED,
                    analysisId = "ana_1"
                ),
                BatchScanItemRecord(
                    id = "item_2",
                    batchId = "batch_interrupted_1",
                    sequenceNo = 2,
                    uriString = "content://b",
                    displayName = "mid_scan.bin",
                    declaredSizeBytes = 1024L,
                    status = BatchItemStatus.SCANNING
                )
            )
        )
        batchRepo.createBatch(unfinished)

        val recovered = batchRepo.recoverInterruptedBatches()
        assertEquals(1, recovered)

        val after = batchRepo.getBatchById("batch_interrupted_1")
        assertNotNull(after)
        assertEquals(BatchScanStatus.INTERRUPTED, after!!.status)
        assertEquals(BatchItemStatus.COMPLETED, after.items[0].status)
        assertEquals(BatchItemStatus.INTERRUPTED, after.items[1].status)
        assertEquals(1, after.retryableCount)
    }

    @Test
    fun analyzeScreen_batchReviewDialogAndQueueCompletionFlow() {
        val fakeStore = FakeBatchSampleStore(failUris = emptySet())
        val fileRepo = RoomFileAnalysisRepository(db, fakeStore)
        val settingsRepo = FakeSettingsRepo()
        val importUseCase = ImportAndAnalyzeFileUseCase(
            sampleStore = fakeStore,
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            clock = clock,
            dispatchers = dispatchers
        )
        val vm = FileSleuthViewModel(
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            importAndAnalyzeFile = importUseCase,
            deleteFileSample = DeleteFileSampleUseCase(fakeStore, fileRepo, dispatchers),
            batchScanRepository = batchRepo,
            prepareBatchPlan = PrepareBatchPlanUseCase(fakeStore, settingsRepo, dispatchers),
            runBatchFileScan = RunBatchFileScanUseCase(importUseCase, batchRepo, clock, dispatchers)
        )

        var openedAnalysisId: String? = null
        composeRule.setContent {
            SentinelTheme {
                AnalyzeScreen(
                    viewModel = vm,
                    onOpenAnalysisDetail = { openedAnalysisId = it }
                )
            }
        }

        composeRule.onNodeWithTag("pick_multiple_files_button").assertIsDisplayed()

        // Trigger pre-scan review as if SAF OpenMultipleDocuments returned 2 URIs
        vm.prepareBatchSelection(listOf("content://ui/doc1.pdf", "content://ui/doc2.txt"))
        composeRule.waitUntil(timeoutMillis = 5_000) {
            org.robolectric.shadows.ShadowLooper.idleMainLooper()
            vm.uiState.value.pendingBatchPlan != null
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("batch_review_dialog").assertIsDisplayed()
        composeRule.onNodeWithTag("batch_start_button").performClick()

        composeRule.waitUntil(timeoutMillis = 5_000) {
            org.robolectric.shadows.ShadowLooper.idleMainLooper()
            val b = vm.uiState.value.activeBatch
            b != null && b.status == BatchScanStatus.COMPLETED
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("batch_queue_card").assertIsDisplayed()
        composeRule.onNodeWithTag("batch_open_item_1").performClick()
        composeRule.waitForIdle()
        assertNotNull(openedAnalysisId)
    }

    private class FakeSettingsRepo : SettingsRepository {
        private val flow = MutableStateFlow(AppSettings())
        override val settings: Flow<AppSettings> = flow
        override suspend fun setImportCapMiB(capMiB: Int) {
            flow.value = flow.value.copy(importCapMiB = capMiB)
        }
        override suspend fun setQuarantineRetentionDays(days: Int) {
            flow.value = flow.value.copy(quarantineRetentionDays = days)
        }
        override suspend fun setThemePreference(preference: ThemePreference) {
            flow.value = flow.value.copy(themePreference = preference)
        }
        override suspend fun resetToDefaults() {
            flow.value = AppSettings()
        }
    }

    private class FakeBatchSampleStore(
        private val failUris: Set<String>
    ) : SampleQuarantineStore {
        override suspend fun inspectUriMetadata(uriString: String): BatchCandidateInput {
            return BatchCandidateInput(
                uriString = uriString,
                displayName = uriString.substringAfterLast('/'),
                declaredSizeBytes = 128L,
                mimeType = "application/octet-stream"
            )
        }

        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> {
            if (uriString in failUris) {
                return Outcome.Failure(DomainError.UnreadableSource("Simulated unreadable source"))
            }
            val name = uriString.substringAfterLast('/')
            val bytes = "%PDF-1.7\nHello $name".toByteArray()
            val hashSuffix = name.hashCode().toUInt().toString(16).padStart(8, '0')
            onProgress(ImportProgress("Checking $name", bytes.size.toLong(), bytes.size.toLong()))
            return Outcome.Success(
                ImportedSampleData(
                    quarantineRelativePath = "quarantine/$name",
                    originalFileName = name,
                    declaredMime = "application/pdf",
                    sizeBytes = bytes.size.toLong(),
                    sha256 = hashSuffix.repeat(8),
                    sha1 = hashSuffix.repeat(5),
                    md5 = hashSuffix.repeat(4),
                    headerBytes = bytes,
                    importTelemetry = FileImportTelemetry()
                )
            )
        }

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean = true
        override suspend fun deleteAllQuarantineFiles(): Int = 0
        override fun quarantineFileExists(relativePath: String): Boolean = true
    }
}
