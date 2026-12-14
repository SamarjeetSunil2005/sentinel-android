package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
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
import com.example.sentinel.data.repository.RoomWatchlistRepository
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.AddToWatchlistUseCase
import com.example.sentinel.domain.usecase.VerifyWatchlistEntryUseCase
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.WatchlistComparator
import com.example.sentinel.engine.file.WatchlistHashObservation
import com.example.sentinel.engine.file.WatchlistOutcome
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.feature.watchlist.FileIntegrityWatchlistScreen
import com.example.sentinel.feature.watchlist.WatchlistViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLooper

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp")
class Wave5WatchlistTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var db: SentinelDatabase
    private lateinit var repo: RoomWatchlistRepository
    private lateinit var clock: SentinelClock
    private lateinit var dispatchers: DispatcherProvider
    private lateinit var settingsRepo: SettingsRepository

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .setQueryExecutor { it.run() }
            .setTransactionExecutor { it.run() }
            .build()
        var now = 1_700_200_000_000L
        clock = object : SentinelClock {
            override fun nowUtcMs(): Long = ++now
            override fun monotonicNanos(): Long = now * 1_000_000L
        }
        dispatchers = object : DispatcherProvider {
            override val io: CoroutineDispatcher = Dispatchers.IO
            override val default: CoroutineDispatcher = Dispatchers.Default
            override val main: CoroutineDispatcher = Dispatchers.Main
        }
        settingsRepo = object : SettingsRepository {
            override val settings: Flow<AppSettings> = MutableStateFlow(AppSettings())
            override suspend fun setImportCapMiB(capMiB: Int) {}
            override suspend fun setQuarantineRetentionDays(days: Int) {}
            override suspend fun setThemePreference(preference: ThemePreference) {}
            override suspend fun resetToDefaults() {}
        }
        repo = RoomWatchlistRepository(db, clock)
    }

    @After
    fun tearDown() {
        db.close()
    }

    @Test
    fun comparatorHandlesCaseInsensitiveMatchAndSignedSizeDelta() {
        val baseSha = "AbCd".repeat(16)
        val same = WatchlistComparator.compare(
            baselineSha256 = baseSha,
            baselineSizeBytes = 1024L,
            observedSha256 = baseSha.lowercase(),
            observedSizeBytes = 1024L
        )
        assertEquals(WatchlistOutcome.UNCHANGED, same.outcome)
        assertTrue(same.hashesMatch)
        assertEquals(0L, same.sizeDeltaBytes)

        val changedLarger = WatchlistComparator.compare(
            baselineSha256 = baseSha,
            baselineSizeBytes = 1024L,
            observedSha256 = "f".repeat(64),
            observedSizeBytes = 1524L
        )
        assertEquals(WatchlistOutcome.CHANGED, changedLarger.outcome)
        assertFalse(changedLarger.hashesMatch)
        assertEquals(500L, changedLarger.sizeDeltaBytes)

        val changedSmaller = WatchlistComparator.compare(
            baselineSha256 = baseSha,
            baselineSizeBytes = 1024L,
            observedSha256 = "0".repeat(64),
            observedSizeBytes = 900L
        )
        assertEquals(WatchlistOutcome.CHANGED, changedSmaller.outcome)
        assertEquals(-124L, changedSmaller.sizeDeltaBytes)
    }

    @Test
    fun verifyUseCaseHandlesUnchangedChangedRevokedAndCancellationWithoutFalseVerdicts() = runBlocking {
        val baselineSha = "1".repeat(64)
        val changedSha = "2".repeat(64)
        var nextHashResult: () -> Outcome<WatchlistHashObservation> = {
            Outcome.Success(WatchlistHashObservation(baselineSha, 4096L, "invoice.pdf", FileType.PDF))
        }
        var importCalls = 0
        val fakeStore = FakeWatchlistSampleStore(
            onHashUri = { nextHashResult() },
            onImportCalled = { importCalls++ }
        )

        val addUseCase = AddToWatchlistUseCase(repo, fakeStore, settingsRepo, dispatchers)
        val verifyUseCase = VerifyWatchlistEntryUseCase(repo, fakeStore, settingsRepo, clock, dispatchers)

        val addedOutcome = addUseCase.addFromUri("content://sentinel/invoice.pdf")
        assertTrue(addedOutcome is Outcome.Success)
        val entry = (addedOutcome as Outcome.Success).value
        assertEquals(WatchlistOutcome.BASELINE_ONLY, entry.lastOutcome)
        // Zero bytes copied to quarantine
        assertEquals(0, importCalls)

        // 1. UNCHANGED
        val unchangedRes = verifyUseCase(entry.id)
        assertTrue(unchangedRes is Outcome.Success)
        val unchangedEntry = (unchangedRes as Outcome.Success).value
        assertEquals(WatchlistOutcome.UNCHANGED, unchangedEntry.lastOutcome)
        assertEquals(1, unchangedEntry.recentVerifications.size)
        assertEquals(0L, unchangedEntry.recentVerifications.first().sizeDeltaBytes)

        // 2. CHANGED with size delta
        nextHashResult = {
            Outcome.Success(WatchlistHashObservation(changedSha, 4352L, "invoice.pdf", FileType.PDF))
        }
        val changedRes = verifyUseCase(entry.id)
        assertTrue(changedRes is Outcome.Success)
        val changedEntry = (changedRes as Outcome.Success).value
        assertEquals(WatchlistOutcome.CHANGED, changedEntry.lastOutcome)
        assertEquals(256L, changedEntry.recentVerifications.first().sizeDeltaBytes)
        assertEquals(changedSha, changedEntry.recentVerifications.first().observedSha256)

        // 3. Revoked SAF permission -> UNABLE_TO_COMPARE
        nextHashResult = {
            Outcome.Failure(
                DomainError.UnreadableSource(
                    detail = "Permission revoked",
                    isPermissionDenied = true
                )
            )
        }
        val revokedRes = verifyUseCase(entry.id)
        assertTrue(revokedRes is Outcome.Success)
        val revokedEntry = (revokedRes as Outcome.Success).value
        assertEquals(WatchlistOutcome.UNABLE_TO_COMPARE, revokedEntry.lastOutcome)
        assertNotNull(revokedEntry.recentVerifications.first().failureReason)
        assertTrue(revokedEntry.recentVerifications.first().failureReason!!.contains("permission", ignoreCase = true))

        val verificationCountBeforeCancel = revokedEntry.recentVerifications.size
        assertEquals(3, verificationCountBeforeCancel)

        // 4. Cancellation -> rethrows CancellationException and NEVER persists a false verdict
        nextHashResult = { throw CancellationException("User cancelled hash stream") }
        try {
            verifyUseCase(entry.id)
            fail("Expected CancellationException to propagate")
        } catch (_: CancellationException) {
            // Expected
        }
        val afterCancel = repo.getEntryById(entry.id)!!
        assertEquals(
            "Cancellation must not record a false verification row",
            verificationCountBeforeCancel,
            afterCancel.recentVerifications.size
        )
        assertEquals(WatchlistOutcome.UNABLE_TO_COMPARE, afterCancel.lastOutcome)
        assertEquals(0, importCalls)
    }

    @Test
    fun watchlistSchemaStoresZeroFileBytesOrBlobColumns() {
        val sqlDb = db.openHelper.readableDatabase
        val tables = listOf("watchlist_entries", "watchlist_verifications")
        for (table in tables) {
            sqlDb.query("PRAGMA table_info($table)").use { cursor ->
                var colCount = 0
                while (cursor.moveToNext()) {
                    colCount++
                    val colName = cursor.getString(1).lowercase()
                    val colType = cursor.getString(2).uppercase()
                    assertFalse("Table $table must never store BLOB file bytes ($colName)", colType.contains("BLOB"))
                    assertFalse("Table $table must never store raw bytes ($colName)", colName.contains("bytes_raw") || colName.contains("content") || colName.contains("stored_path"))
                }
                assertTrue("Expected columns in $table", colCount > 0)
            }
        }
    }

    @Test
    fun watchlistScreenShowsHonestManualCopyAndVerifiesSavedBaseline() {
        val baselineSha = "9".repeat(64)
        val fakeStore = FakeWatchlistSampleStore(
            onHashUri = {
                Outcome.Success(
                    WatchlistHashObservation(
                        sha256 = baselineSha,
                        sizeBytes = 2048L,
                        displayName = "release-checksum.apk",
                        detectedType = FileType.APK_ARCHIVE
                    )
                )
            }
        )
        val entry = runBlocking {
            repo.addBaselineEntry(
                label = "release-checksum.apk",
                baselineSha256 = baselineSha,
                baselineSizeBytes = 2048L,
                detectedType = "APK",
                sourceUriString = "content://sentinel/release-checksum.apk"
            )
        }
        val addUseCase = AddToWatchlistUseCase(repo, fakeStore, settingsRepo, dispatchers)
        val verifyUseCase = VerifyWatchlistEntryUseCase(repo, fakeStore, settingsRepo, clock, dispatchers)
        val vm = WatchlistViewModel(repo, addUseCase, verifyUseCase)

        composeRule.setContent {
            SentinelTheme {
                FileIntegrityWatchlistScreen(
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        // Wait for Room entry to flow into UI
        composeRule.waitUntil(timeoutMillis = 5_000L) {
            ShadowLooper.idleMainLooper()
            vm.uiState.value.entries.isNotEmpty()
        }
        composeRule.waitForIdle()

        // Honest manual verification & non-malware copy
        composeRule.onNodeWithText("Manual SHA-256 baseline check").assertIsDisplayed()
        composeRule.onNodeWithText("release-checksum.apk").assertIsDisplayed()
        composeRule.onNodeWithTag("watchlist_outcome_${entry.id}").assertIsDisplayed()

        // Trigger on-demand verification
        composeRule.onNodeWithTag("watchlist_verify_${entry.id}").performClick()

        composeRule.waitUntil(timeoutMillis = 5_000L) {
            ShadowLooper.idleMainLooper()
            vm.uiState.value.entries.firstOrNull()?.lastOutcome == WatchlistOutcome.UNCHANGED
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithText("Unchanged").assertIsDisplayed()

        // Expand baseline hash & verification history
        composeRule.onNodeWithTag("watchlist_list")
            .performScrollToNode(hasTestTag("watchlist_expand_${entry.id}"))
        composeRule.onNodeWithTag("watchlist_expand_${entry.id}").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithText(baselineSha).assertIsDisplayed()
    }

    private class FakeWatchlistSampleStore(
        private val onHashUri: () -> Outcome<WatchlistHashObservation>,
        private val onImportCalled: () -> Unit = {}
    ) : SampleQuarantineStore {
        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> {
            onImportCalled()
            return Outcome.Failure(DomainError.StorageUnavailable("Should never copy bytes for watchlist"))
        }

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean = false
        override suspend fun deleteAllQuarantineFiles(): Int = 0
        override fun quarantineFileExists(relativePath: String): Boolean = false

        override suspend fun computeFileHashFromUri(
            uriString: String,
            maxBytes: Long
        ): Outcome<WatchlistHashObservation> = onHashUri()
    }
}
