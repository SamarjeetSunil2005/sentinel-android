package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.entity.WipeReport
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.MaintenanceRepository
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.StreamingHasher
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.LimitKind
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream

/**
 * Pure-JVM integration tests for Phase 1 FileSleuth use cases:
 * import -> hash -> magic type -> persistence -> deletion -> limits -> cancellation -> error paths -> complete wipe.
 */
class FileSleuthUseCaseTest {

    private val dispatchers = object : DispatcherProvider {
        override val main: CoroutineDispatcher = Dispatchers.Unconfined
        override val io: CoroutineDispatcher = Dispatchers.Unconfined
        override val default: CoroutineDispatcher = Dispatchers.Unconfined
    }

    private val clock = object : SentinelClock {
        private var now = 1_765_100_000_000L
        override fun nowUtcMs(): Long = now++
    }

    @Test
    fun `import, analyze, persist, and delete workflow succeeds end to end`() = runBlocking {
        val store = InMemoryQuarantineStore()
        val repo = InMemoryFileRepository()
        val settings = InMemorySettingsRepository()

        val pdfBytes = "%PDF-1.7\n%clean test doc".toByteArray(Charsets.US_ASCII)
        store.registerFixture("content://test/spec.pdf", "spec.pdf", "application/pdf", pdfBytes)

        val importUseCase = ImportAndAnalyzeFileUseCase(store, repo, settings, clock, dispatchers)
        val deleteUseCase = DeleteFileSampleUseCase(store, repo, dispatchers)

        val outcome = importUseCase("content://test/spec.pdf")
        assertTrue(outcome is Outcome.Success)
        val record = (outcome as Outcome.Success).value

        assertEquals(FileType.PDF, record.sample.detectedType)
        assertEquals(Verdict.NOT_FLAGGED, record.verdict)
        assertEquals(1, repo.observeSampleCount().first())
        val savedPath = requireNotNull(record.sample.storedPath)
        assertTrue(store.quarantineFileExists(savedPath))
        assertEquals("FILE_ANALYZED", repo.recordedEvents.single().type)
        assertEquals(AlertState.NONE, repo.recordedEvents.single().alertState)

        val deleteOutcome = deleteUseCase(record.sample.id)
        assertTrue(deleteOutcome is Outcome.Success)
        assertEquals(0, repo.observeSampleCount().first())
        assertFalse(store.quarantineFileExists(savedPath))
    }

    @Test
    fun `disguised ELF executable with pdf extension persists FS-GEN-001 finding and OPEN alert`() = runBlocking {
        val store = InMemoryQuarantineStore()
        val repo = InMemoryFileRepository()
        val settings = InMemorySettingsRepository()

        val elfBytes = byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00)
        store.registerFixture("content://test/bill.pdf", "bill.pdf", "application/pdf", elfBytes)

        val importUseCase = ImportAndAnalyzeFileUseCase(store, repo, settings, clock, dispatchers)
        val outcome = importUseCase("content://test/bill.pdf")
        assertTrue(outcome is Outcome.Success)
        val record = (outcome as Outcome.Success).value

        assertEquals(FileType.ELF, record.sample.detectedType)
        assertEquals(Verdict.SUSPICIOUS, record.verdict)
        assertEquals("FS-GEN-001", record.findings.single().code)
        assertEquals(AlertState.OPEN, repo.recordedEvents.single().alertState)
    }

    @Test
    fun `import failure due to size cap leaves zero stored files and zero DB records`() = runBlocking {
        val store = InMemoryQuarantineStore().apply {
            forcedError = DomainError.ImportSizeExceeded(
                limitHit = LimitHit(LimitKind.IMPORT_SIZE, 50L * 1024 * 1024, 60L * 1024 * 1024, "saf_precheck"),
                limitMiB = 50
            )
        }
        val repo = InMemoryFileRepository()
        val settings = InMemorySettingsRepository()
        val importUseCase = ImportAndAnalyzeFileUseCase(store, repo, settings, clock, dispatchers)

        val outcome = importUseCase("content://test/huge.iso")
        assertTrue(outcome is Outcome.Failure)
        assertTrue((outcome as Outcome.Failure).error is DomainError.ImportSizeExceeded)
        assertEquals(0, repo.observeSampleCount().first())
        assertEquals(0, store.quarantineCount())
    }

    @Test
    fun `cancellation during persistence cleans up imported quarantine copy`() = runBlocking {
        val store = InMemoryQuarantineStore()
        val repo = InMemoryFileRepository().apply { throwOnSave = CancellationException("cancelled") }
        val settings = InMemorySettingsRepository()
        store.registerFixture("content://test/a.txt", "a.txt", "text/plain", "hello".toByteArray())

        val importUseCase = ImportAndAnalyzeFileUseCase(store, repo, settings, clock, dispatchers)
        var caught = false
        try {
            importUseCase("content://test/a.txt")
        } catch (_: CancellationException) {
            caught = true
        }

        assertTrue(caught)
        assertEquals(0, store.quarantineCount())
        assertEquals(0, repo.observeSampleCount().first())
    }

    @Test
    fun `persistence exception rolls back quarantine file and returns Failure`() = runBlocking {
        val store = InMemoryQuarantineStore()
        val repo = InMemoryFileRepository().apply { throwOnSave = IllegalStateException("disk full") }
        val settings = InMemorySettingsRepository()
        store.registerFixture("content://test/b.txt", "b.txt", "text/plain", "hello".toByteArray())

        val importUseCase = ImportAndAnalyzeFileUseCase(store, repo, settings, clock, dispatchers)
        val outcome = importUseCase("content://test/b.txt")

        assertTrue(outcome is Outcome.Failure)
        assertEquals(0, store.quarantineCount())
    }

    @Test
    fun `complete wipe clears quarantine, repository, and resets settings`() = runBlocking {
        val store = InMemoryQuarantineStore()
        val repo = InMemoryFileRepository()
        val settings = InMemorySettingsRepository()
        store.registerFixture("content://test/c.txt", "c.txt", "text/plain", "wipe me".toByteArray())
        settings.setImportCapMiB(90)

        val importUseCase = ImportAndAnalyzeFileUseCase(store, repo, settings, clock, dispatchers)
        assertTrue(importUseCase("content://test/c.txt") is Outcome.Success)

        val wipeUseCase = WipeAllDataUseCase(
            maintenanceRepository = object : MaintenanceRepository {
                override suspend fun wipeAllLocalData(): WipeReport {
                    val deleted = store.deleteAllQuarantineFiles()
                    repo.clearAll()
                    settings.resetToDefaults()
                    return WipeReport(deleted, databaseCleared = true, settingsReset = true)
                }
            },
            dispatchers = dispatchers
        )

        val report = (wipeUseCase() as Outcome.Success).value
        assertEquals(1, report.quarantineFilesDeleted)
        assertEquals(0, store.quarantineCount())
        assertEquals(0, repo.observeSampleCount().first())
        assertEquals(ResourceBudget.DEFAULT_IMPORT_CAP_MIB, settings.settings.first().importCapMiB)
    }

    private class InMemoryQuarantineStore : SampleQuarantineStore {
        private data class Fixture(val name: String, val mime: String, val bytes: ByteArray)
        private val fixtures = mutableMapOf<String, Fixture>()
        private val quarantine = mutableMapOf<String, ByteArray>()
        var forcedError: DomainError? = null

        fun registerFixture(uri: String, name: String, mime: String, bytes: ByteArray) {
            fixtures[uri] = Fixture(name, mime, bytes)
        }

        fun quarantineCount(): Int = quarantine.size

        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> {
            forcedError?.let { return Outcome.Failure(it) }
            val fixture = fixtures[uriString]
                ?: return Outcome.Failure(DomainError.UnreadableSource("Missing fixture $uriString"))
            val hashed = StreamingHasher.copyAndHash(
                input = ByteArrayInputStream(fixture.bytes),
                output = null,
                budget = budget
            )
            val id = "Q_${quarantine.size + 1}"
            quarantine[id] = fixture.bytes
            return Outcome.Success(
                ImportedSampleData(
                    quarantineRelativePath = id,
                    originalFileName = fixture.name,
                    declaredMime = fixture.mime,
                    sizeBytes = hashed.totalBytes,
                    sha256 = hashed.sha256,
                    sha1 = hashed.sha1,
                    md5 = hashed.md5,
                    headerBytes = hashed.headerBytes
                )
            )
        }

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean =
            quarantine.remove(relativePath) != null

        override suspend fun deleteAllQuarantineFiles(): Int {
            val count = quarantine.size
            quarantine.clear()
            return count
        }

        override fun quarantineFileExists(relativePath: String): Boolean =
            quarantine.containsKey(relativePath)
    }

    private class InMemoryFileRepository : FileAnalysisRepository {
        private val records = MutableStateFlow<List<FileAnalysisRecord>>(emptyList())
        val recordedEvents = mutableListOf<SecurityEvent>()
        var throwOnSave: Throwable? = null

        override fun observeRecentAnalyses(limit: Int): Flow<List<FileAnalysisRecord>> =
            records.map { it.take(limit) }

        override fun observeAnalysisById(analysisId: String): Flow<FileAnalysisRecord?> =
            records.map { list -> list.firstOrNull { it.id == analysisId } }

        override fun observeSampleCount(): Flow<Int> =
            records.map { list -> list.map { it.sample.id }.distinct().size }

        override suspend fun saveAnalysisBundle(record: FileAnalysisRecord, securityEvent: SecurityEvent) {
            throwOnSave?.let { throw it }
            records.value = listOf(record) + records.value
            recordedEvents += securityEvent
        }

        override suspend fun getSampleStoredPath(sampleId: String): String? =
            records.value.firstOrNull { it.sample.id == sampleId }?.sample?.storedPath

        override suspend fun deleteSampleAndAnalyses(sampleId: String) {
            records.value = records.value.filterNot { it.sample.id == sampleId }
        }

        fun clearAll() {
            records.value = emptyList()
            recordedEvents.clear()
        }
    }

    private class InMemorySettingsRepository : SettingsRepository {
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
