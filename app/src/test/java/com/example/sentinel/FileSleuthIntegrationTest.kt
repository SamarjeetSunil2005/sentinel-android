package com.example.sentinel

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.repository.LocalMaintenanceRepository
import com.example.sentinel.data.repository.RoomEventRepository
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.DeleteFileSampleUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.WipeAllDataUseCase
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.platform.files.SafSampleQuarantineStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class FileSleuthIntegrationTest {

    private lateinit var context: Context
    private lateinit var database: SentinelDatabase
    private lateinit var quarantineDir: File
    private lateinit var fixtureDir: File
    private lateinit var sampleStore: SafSampleQuarantineStore
    private lateinit var fileRepository: RoomFileAnalysisRepository
    private lateinit var eventRepository: RoomEventRepository
    private lateinit var settingsRepository: FakeSettingsRepository
    private lateinit var importUseCase: ImportAndAnalyzeFileUseCase
    private lateinit var deleteUseCase: DeleteFileSampleUseCase
    private lateinit var wipeUseCase: WipeAllDataUseCase

    private val testDispatchers = object : DispatcherProvider {
        override val main: CoroutineDispatcher = Dispatchers.Unconfined
        override val io: CoroutineDispatcher = Dispatchers.Unconfined
        override val default: CoroutineDispatcher = Dispatchers.Unconfined
    }

    private val fixedClock = object : SentinelClock {
        private var current = 1_765_000_000_000L
        override fun nowUtcMs(): Long = current++
    }

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        database = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        val uniqueRoot = File(context.cacheDir, "sentinel_test_${System.nanoTime()}")
        quarantineDir = File(uniqueRoot, "quarantine").apply { mkdirs() }
        fixtureDir = File(uniqueRoot, "fixtures").apply { mkdirs() }

        sampleStore = SafSampleQuarantineStore(context, quarantineDir)
        fileRepository = RoomFileAnalysisRepository(database, sampleStore)
        eventRepository = RoomEventRepository(database, fixedClock)
        settingsRepository = FakeSettingsRepository()

        importUseCase = ImportAndAnalyzeFileUseCase(
            sampleStore = sampleStore,
            fileRepository = fileRepository,
            settingsRepository = settingsRepository,
            clock = fixedClock,
            dispatchers = testDispatchers
        )
        deleteUseCase = DeleteFileSampleUseCase(
            sampleStore = sampleStore,
            fileRepository = fileRepository,
            dispatchers = testDispatchers
        )
        wipeUseCase = WipeAllDataUseCase(
            maintenanceRepository = LocalMaintenanceRepository(database, sampleStore, settingsRepository),
            dispatchers = testDispatchers
        )
    }

    @After
    fun tearDown() {
        database.close()
        quarantineDir.parentFile?.deleteRecursively()
    }

    @Test
    fun `end to end import persists real hashes, magic type, quarantine copy, and supports deletion`() = runBlocking {
        val pdfFile = File(fixtureDir, "benign_spec.pdf")
        pdfFile.writeBytes("%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".toByteArray(Charsets.US_ASCII))

        val outcome = importUseCase(Uri.fromFile(pdfFile).toString())
        assertTrue("Expected Success but got $outcome", outcome is Outcome.Success)
        val record = (outcome as Outcome.Success).value

        assertEquals(FileType.PDF, record.sample.detectedType)
        assertEquals(Verdict.NOT_FLAGGED, record.verdict)
        assertEquals(pdfFile.length(), record.sample.sizeBytes)
        assertEquals(64, record.sample.sha256.length)
        assertEquals(40, record.sample.sha1.length)
        assertEquals(32, record.sample.md5.length)

        // Verify quarantine copy uses random ULID with zero extension and exists on disk
        val storedPath = record.sample.storedPath
        assertNotNull(storedPath)
        assertFalse(storedPath!!.contains(".pdf"))
        assertTrue(sampleStore.quarantineFileExists(storedPath))

        // Verify persisted in Room
        val persisted = fileRepository.observeRecentAnalyses().first()
        assertEquals(1, persisted.size)
        assertEquals(record.id, persisted.first().id)

        val events = eventRepository.observeRecentEvents().first()
        assertEquals(1, events.size)
        assertEquals("FILE_ANALYZED", events.first().type)

        // Delete sample and verify both quarantine file and DB rows are gone
        val delOutcome = deleteUseCase(record.sample.id)
        assertTrue(delOutcome is Outcome.Success)
        assertFalse(sampleStore.quarantineFileExists(storedPath))
        assertEquals(0, fileRepository.observeRecentAnalyses().first().size)
    }

    @Test
    fun `disguised executable fixture persists FS-GEN-001 finding and OPEN alert`() = runBlocking {
        val fakeDoc = File(fixtureDir, "statement.pdf")
        fakeDoc.writeBytes(byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00))

        val outcome = importUseCase(Uri.fromFile(fakeDoc).toString())
        assertTrue(outcome is Outcome.Success)
        val record = (outcome as Outcome.Success).value

        assertEquals(FileType.ELF, record.sample.detectedType)
        assertEquals(Verdict.SUSPICIOUS, record.verdict)
        assertEquals(1, record.findings.size)
        assertEquals("FS-GEN-001", record.findings.first().code)

        val openAlerts = eventRepository.observeOpenAlertCount().first()
        assertEquals(1, openAlerts)
        val event = eventRepository.observeRecentEvents().first().first()
        assertEquals(AlertState.OPEN, event.alertState)
    }

    @Test
    fun `oversized file exceeding configured budget is rejected with zero orphan quarantine files`() = runBlocking {
        val bigFile = File(fixtureDir, "oversize.bin")
        bigFile.writeBytes(ByteArray(16_384) { 0x55 })

        val tightBudget = ResourceBudget(
            maxImportBytes = 4096L,
            streamingBufferBytes = 2048,
            headerProbeBytes = 128
        )
        val outcome = sampleStore.importFromUri(
            uriString = Uri.fromFile(bigFile).toString(),
            budget = tightBudget
        )

        assertTrue("Expected ImportSizeExceeded failure", outcome is Outcome.Failure)
        assertTrue((outcome as Outcome.Failure).error is DomainError.ImportSizeExceeded)
        assertEquals(0, quarantineDir.listFiles()?.size ?: 0)
    }

    @Test
    fun `missing or unreadable URI returns UnreadableSource error cleanly`() = runBlocking {
        val missing = File(fixtureDir, "does_not_exist.dat")
        val outcome = importUseCase(Uri.fromFile(missing).toString())

        assertTrue(outcome is Outcome.Failure)
        assertTrue((outcome as Outcome.Failure).error is DomainError.UnreadableSource)
        assertEquals(0, quarantineDir.listFiles()?.size ?: 0)
        assertEquals(0, fileRepository.observeRecentAnalyses().first().size)
    }

    @Test
    fun `cancelling import mid-stream removes temporary quarantine file`() = runBlocking {
        val streamFile = File(fixtureDir, "cancel_target.bin")
        streamFile.writeBytes(ByteArray(262_144) { 0x33 })
        var cancelled = false

        val job = launch {
            try {
                sampleStore.importFromUri(
                    uriString = Uri.fromFile(streamFile).toString(),
                    budget = ResourceBudget(
                        maxImportBytes = 1_048_576L,
                        streamingBufferBytes = 4096,
                        headerProbeBytes = 256
                    ),
                    onProgress = { progress ->
                        if (progress.bytesProcessed >= 16_384L) {
                            throw CancellationException("User cancelled")
                        }
                    }
                )
            } catch (_: CancellationException) {
                cancelled = true
            }
        }
        job.join()

        assertTrue(cancelled)
        assertEquals(0, quarantineDir.listFiles()?.size ?: 0)
    }

    @Test
    fun `complete wipe deletes all quarantine files, Room records, and resets settings`() = runBlocking {
        val sampleFile = File(fixtureDir, "note.txt")
        sampleFile.writeText("Sample text content for wipe verification")
        settingsRepository.setImportCapMiB(80)

        val imported = importUseCase(Uri.fromFile(sampleFile).toString())
        assertTrue(imported is Outcome.Success)
        assertEquals(1, quarantineDir.listFiles()?.size ?: 0)

        val wipeOutcome = wipeUseCase()
        assertTrue(wipeOutcome is Outcome.Success)
        val report = (wipeOutcome as Outcome.Success).value

        assertEquals(1, report.quarantineFilesDeleted)
        assertTrue(report.databaseCleared)
        assertTrue(report.settingsReset)
        assertEquals(0, quarantineDir.listFiles()?.size ?: 0)
        assertEquals(0, fileRepository.observeRecentAnalyses().first().size)
        assertEquals(0, eventRepository.observeRecentEvents().first().size)
        assertEquals(ResourceBudget.DEFAULT_IMPORT_CAP_MIB, settingsRepository.settings.first().importCapMiB)
    }

    @Test
    fun `quarantine store cleans orphan part staging files, sanitizes display names, and classifies ENOSPC`() = runBlocking {
        val orphanPart = File(quarantineDir, "01TESTORPHAN.part").apply { writeText("partial") }
        val validSample = File(quarantineDir, "01VALIDULID").apply { writeText("complete") }
        assertFalse("Staging .part file must never be exposed as an existing quarantine file", sampleStore.quarantineFileExists("01TESTORPHAN.part"))
        assertTrue(sampleStore.quarantineFileExists("01VALIDULID"))

        val cleaned = sampleStore.cleanupOrphanStagingFiles()
        assertEquals(1, cleaned)
        assertFalse(orphanPart.exists())
        assertTrue(validSample.exists())

        assertEquals("report.pdf", SafSampleQuarantineStore.sanitizeDisplayName("../../secret/report.pdf"))
        assertEquals("clean_name.apk", SafSampleQuarantineStore.sanitizeDisplayName("C:\\temp\\clean_name\u0000.apk"))
        assertEquals(null, SafSampleQuarantineStore.sanitizeDisplayName("   \u0000\n  "))
        assertTrue(SafSampleQuarantineStore.isStorageFullException(java.io.IOException("write failed: ENOSPC (No space left on device)")))
        assertFalse(SafSampleQuarantineStore.isStorageFullException(java.io.IOException("connection reset")))
    }

    private class FakeSettingsRepository : SettingsRepository {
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

        override suspend fun resetToDefaults() {
            state.value = AppSettings()
        }
    }
}
