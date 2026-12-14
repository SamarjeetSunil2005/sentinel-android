package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import com.example.sentinel.data.repository.RoomCaseRepository
import com.example.sentinel.data.repository.RoomDeviceAuditRepository
import com.example.sentinel.data.repository.RoomEventRepository
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.data.repository.RoomNetWatchRepository
import com.example.sentinel.data.repository.RoomUrlScanRepository
import com.example.sentinel.domain.entity.ActionableAlertItem
import com.example.sentinel.domain.entity.ActionableAlertTargetKind
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.DashboardSummary
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileDeletionScope
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.entity.WipeReport
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.platform.ConnectivityInspector
import com.example.sentinel.domain.platform.LinkSafeFetcher
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.MaintenanceRepository
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.AddSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.DeleteFileSampleUseCase
import com.example.sentinel.domain.usecase.DeleteUrlScanUseCase
import com.example.sentinel.domain.usecase.EvaluateDnsPolicyUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.ObserveDashboardSummaryUseCase
import com.example.sentinel.domain.usecase.ObserveUrlScansUseCase
import com.example.sentinel.domain.usecase.RefreshNetworkOverviewUseCase
import com.example.sentinel.domain.usecase.RemoveSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.WipeAllDataUseCase
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.SystemSentinelClock
import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.file.EntropyAnalyzer
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.network.DnsPolicyAction
import com.example.sentinel.engine.network.DnsPolicyDecision
import com.example.sentinel.engine.network.NetworkConnectivitySnapshot
import com.example.sentinel.engine.network.NetworkTransportType
import com.example.sentinel.engine.network.PrivateDnsMode
import com.example.sentinel.engine.url.RedirectHop
import com.example.sentinel.engine.url.SafeFetchSummary
import com.example.sentinel.engine.url.UrlScanRecord
import com.example.sentinel.engine.url.UrlScanSource
import com.example.sentinel.feature.cases.CasesScreen
import com.example.sentinel.feature.cases.CasesViewModel
import com.example.sentinel.feature.dashboard.DashboardContent
import com.example.sentinel.feature.filesleuth.FileAnalysisDetailScreen
import com.example.sentinel.feature.filesleuth.FileSleuthViewModel
import com.example.sentinel.feature.netwatch.NetWatchScreen
import com.example.sentinel.feature.netwatch.NetWatchViewModel
import com.example.sentinel.feature.phishlens.PhishLensScreen
import com.example.sentinel.feature.phishlens.PhishLensViewModel
import com.example.sentinel.feature.settings.SettingsScreen
import com.example.sentinel.feature.settings.SettingsViewModel
import java.io.ByteArrayInputStream
import java.io.File
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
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

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class UiPolishAndVisualizationsTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var context: Context
    private lateinit var db: SentinelDatabase
    private lateinit var quarantineDir: File

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        quarantineDir = File(context.cacheDir, "ui_polish_test_q_${System.nanoTime()}").apply { mkdirs() }
    }

    @After
    fun tearDown() {
        db.close()
        quarantineDir.deleteRecursively()
    }

    @Test
    fun homeAlertAggregation_separatesDeviceAlertFromCleanFileAndClearsOnDelete() = runBlocking<Unit> {
        val store = DiskTestSampleStore(quarantineDir)
        val clock = SystemSentinelClock()
        val fileRepo = RoomFileAnalysisRepository(db, store)
        val eventRepo = RoomEventRepository(db, clock)
        val caseRepo = RoomCaseRepository(db)
        val deviceRepo = RoomDeviceAuditRepository(db)
        val urlRepo = RoomUrlScanRepository(db)
        val capInspector = object : CapabilityInspector {
            override fun inspectCurrentCapabilities(): List<CapabilityStatus> = listOf(
                CapabilityStatus("filesleuth", "File checks", SourceModule.FILE, CapabilityState.AVAILABLE, "Ready"),
                CapabilityStatus("device_security_audit", "Device security", SourceModule.DEVICE, CapabilityState.AVAILABLE, "Ready")
            )
        }

        // 1. Insert a clean file analysis + an open device audit finding
        val cleanRecord = buildAnalysisRecord(
            id = "clean-file-1",
            sampleId = "sample-clean-1",
            fileName = "receipt.pdf",
            verdict = Verdict.NOT_FLAGGED,
            sha256 = "1".repeat(64)
        )
        fileRepo.saveAnalysisBundle(
            record = cleanRecord,
            securityEvent = buildFileEvent("ev-clean-1", "1".repeat(64), "Checked receipt.pdf", AlertState.NONE)
        )

        val deviceFinding = buildFinding(
            id = "dev-f1",
            code = "DEV_UNKNOWN_SOURCES",
            module = SourceModule.DEVICE,
            subjectKind = "DEVICE_AUDIT",
            subjectId = "audit-1",
            title = "Install unknown apps enabled",
            explanation = "Browser can install APKs directly."
        )
        deviceRepo.saveAuditBundle(
            record = DeviceAuditRecord(
                id = "audit-1",
                startedAtUtcMs = 1_000L,
                completedAtUtcMs = 1_500L,
                completeness = InventoryCompleteness.PARTIAL,
                completenessReason = "Android 11+ visibility rules",
                androidVersion = "14",
                apiLevel = 34,
                securityPatch = "2026-10-05",
                screenLockSecure = true,
                biometricStatus = "Enrolled",
                apps = emptyList(),
                postureChecks = emptyList(),
                findings = listOf(deviceFinding)
            ),
            securityEvent = SecurityEvent(
                id = "ev-dev-1",
                type = "DEVICE_AUDIT_COMPLETED",
                sourceModule = SourceModule.DEVICE,
                occurredAtUtcMs = 1_500L,
                lastOccurredAtUtcMs = 1_500L,
                recordedAtUtcMs = 1_500L,
                occurrenceCount = 1,
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                summary = "Device check found 1 item to review",
                entityKind = "DEVICE_AUDIT",
                entityRef = "audit-1",
                mode = EventMode.MANUAL,
                alertState = AlertState.OPEN,
                dedupeKey = null
            )
        )

        val useCase = ObserveDashboardSummaryUseCase(
            fileRepository = fileRepo,
            eventRepository = eventRepo,
            caseRepository = caseRepo,
            capabilityInspector = capInspector,
            deviceAuditRepository = deviceRepo,
            urlScanRepository = urlRepo
        )

        val summaryWithDeviceAlert = useCase().first()
        assertEquals(1, summaryWithDeviceAlert.analyzedFileCount)
        assertEquals(1, summaryWithDeviceAlert.deviceAuditCount)
        assertEquals(1, summaryWithDeviceAlert.openAlertCount)
        assertTrue(summaryWithDeviceAlert.unresolvedFileFindings.isEmpty())
        assertEquals(1, summaryWithDeviceAlert.unresolvedDeviceFindings.size)
        assertEquals(ActionableAlertTargetKind.DEVICE_AUDIT, summaryWithDeviceAlert.primaryActionableFinding?.targetKind)
        assertEquals("audit-1", summaryWithDeviceAlert.primaryActionableFinding?.targetId)

        // 2. Running a newer clean device audit supersedes stale open device alerts
        deviceRepo.saveAuditBundle(
            record = DeviceAuditRecord(
                id = "audit-2",
                startedAtUtcMs = 2_000L,
                completedAtUtcMs = 2_500L,
                completeness = InventoryCompleteness.PARTIAL,
                completenessReason = "Android 11+ visibility rules",
                androidVersion = "14",
                apiLevel = 34,
                securityPatch = "2026-10-05",
                screenLockSecure = true,
                biometricStatus = "Enrolled",
                apps = emptyList(),
                postureChecks = emptyList(),
                findings = emptyList()
            ),
            securityEvent = SecurityEvent(
                id = "ev-dev-2",
                type = "DEVICE_AUDIT_COMPLETED",
                sourceModule = SourceModule.DEVICE,
                occurredAtUtcMs = 2_500L,
                lastOccurredAtUtcMs = 2_500L,
                recordedAtUtcMs = 2_500L,
                occurrenceCount = 1,
                severity = Severity.INFO,
                confidence = Confidence.HIGH,
                summary = "Device check found no urgent issues",
                entityKind = "DEVICE_AUDIT",
                entityRef = "audit-2",
                mode = EventMode.MANUAL,
                alertState = AlertState.NONE,
                dedupeKey = null
            )
        )
        val summaryAfterCleanAudit = useCase().first()
        assertEquals(0, summaryAfterCleanAudit.openAlertCount)
        assertTrue(summaryAfterCleanAudit.unresolvedDeviceFindings.isEmpty())
        assertEquals(2, summaryAfterCleanAudit.deviceAuditCount)

        // 3. Insert a suspicious file, verify exact attribution, then delete it and verify no orphaned alert remains
        val flaggedRecord = buildAnalysisRecord(
            id = "flagged-file-1",
            sampleId = "sample-flagged-1",
            fileName = "invoice_macro.apk",
            verdict = Verdict.SUSPICIOUS,
            sha256 = "2".repeat(64)
        )
        fileRepo.saveAnalysisBundle(
            record = flaggedRecord,
            securityEvent = buildFileEvent("ev-flagged-1", "2".repeat(64), "Checked invoice_macro.apk", AlertState.OPEN)
        )

        val summaryWithFlaggedFile = useCase().first()
        assertEquals(1, summaryWithFlaggedFile.openAlertCount)
        assertEquals(1, summaryWithFlaggedFile.unresolvedFileFindings.size)
        assertEquals("invoice_macro.apk", summaryWithFlaggedFile.unresolvedFileFindings.first().title)
        assertEquals(ActionableAlertTargetKind.FILE_ANALYSIS, summaryWithFlaggedFile.primaryActionableFinding?.targetKind)

        fileRepo.deleteSampleAndAnalyses("sample-flagged-1")
        val summaryAfterDelete = useCase().first()
        assertEquals(0, summaryAfterDelete.openAlertCount)
        assertTrue(summaryAfterDelete.unresolvedFileFindings.isEmpty())
        assertTrue(eventRepo.observeOpenAlerts().first().isEmpty())
    }

    @Test
    fun homeScreen_displaysOverviewMetricsAndRoutesReviewToExactTarget() {
        val cleanFile = buildAnalysisRecord("a-clean", "s-clean", "notes.txt", Verdict.NOT_FLAGGED, "3".repeat(64))
        val deviceAlert = ActionableAlertItem(
            id = "dev-ev-1",
            module = SourceModule.DEVICE,
            title = "Device security · 1 item to review",
            detail = "Device check found 1 item to review (3 apps reviewed)",
            severity = Severity.MEDIUM,
            occurredAtUtcMs = 5_000L,
            targetKind = ActionableAlertTargetKind.DEVICE_AUDIT,
            targetId = "audit-99"
        )
        val summary = DashboardSummary(
            analyzedFileCount = 1,
            deviceAuditCount = 2,
            urlScanCount = 3,
            openAlertCount = 1,
            openCaseCount = 0,
            recentEvents = emptyList(),
            latestFileAnalysis = cleanFile,
            capabilities = listOf(
                CapabilityStatus("filesleuth", "File checks", SourceModule.FILE, CapabilityState.AVAILABLE, "Ready"),
                CapabilityStatus("device_security_audit", "Device security", SourceModule.DEVICE, CapabilityState.AVAILABLE, "Ready"),
                CapabilityStatus("netwatch_dns_vpn", "Live VPN", SourceModule.NETWORK, CapabilityState.UNAVAILABLE, "Device test required")
            ),
            recentFileAnalyses = listOf(cleanFile),
            unresolvedDeviceFindings = listOf(deviceAlert)
        )

        var reviewedAlert: ActionableAlertItem? = null
        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                DashboardContent(
                    summary = summary,
                    onOpenAnalyze = {},
                    onOpenProtect = {},
                    onOpenActivity = {},
                    onOpenAnalysisDetail = {},
                    onReviewAlert = { reviewedAlert = it }
                )
            }
        }

        // Exact singular wording & separate device alert identification (NOT blamed on notes.txt)
        composeRule.onNodeWithText("1 item to review").assertIsDisplayed()
        composeRule.onNodeWithText("Device: 1 check to review").assertIsDisplayed()
        composeRule.onNodeWithTag("home_primary_alert_target").assertIsDisplayed()
        composeRule.onNodeWithTag("home_review_alert_cta").performClick()
        assertEquals(ActionableAlertTargetKind.DEVICE_AUDIT, reviewedAlert?.targetKind)
        assertEquals("audit-99", reviewedAlert?.targetId)

        // Compact security overview card displays real counts (never a universal score)
        composeRule.onNodeWithTag("home_screen").performScrollToNode(hasTestTag("home_overview_card"))
        composeRule.onNodeWithTag("home_metric_files").assertIsDisplayed()
        composeRule.onNodeWithTag("home_metric_device_checks").assertIsDisplayed()
        composeRule.onNodeWithTag("home_metric_findings").assertIsDisplayed()
        composeRule.onNodeWithTag("home_metric_capabilities").assertIsDisplayed()
    }

    @Test
    fun deleteFileSampleUseCase_distinguishesTempFileOnlyHistoryOnlyAndCombinedDeletion() = runBlocking<Unit> {
        val storage = DiskTestSampleStore(quarantineDir)
        val fileRepo = RoomFileAnalysisRepository(db, storage)
        val deleteUseCase = DeleteFileSampleUseCase(
            sampleStore = storage,
            fileRepository = fileRepo,
            dispatchers = DefaultDispatcherProvider()
        )

        // Sample 1: temp-only delete retains history, then history-only delete removes record
        val tempFile1 = File(quarantineDir, "sample1.bin").apply { writeText("hello") }
        val rec1 = buildAnalysisRecord("an-1", "s-1", "sample1.bin", Verdict.NOT_FLAGGED, "a".repeat(64), storedPath = "sample1.bin")
        fileRepo.saveAnalysisBundle(rec1, buildFileEvent("ev-1", "a".repeat(64), "Checked sample1.bin", AlertState.NONE))

        val tempOnlyRes = deleteUseCase.delete("s-1", FileDeletionScope.TEMPORARY_FILE_ONLY)
        assertTrue(tempOnlyRes is Outcome.Success)
        val tempOnlyVal = (tempOnlyRes as Outcome.Success).value
        assertEquals("Temporary file deleted. Analysis history retained.", tempOnlyVal.userMessage)
        assertFalse(tempFile1.exists())
        val retained = fileRepo.observeAnalysisById("an-1").first()
        assertNotNull(retained)
        assertNull(retained?.sample?.storedPath)

        val historyOnlyRes = deleteUseCase.delete("s-1", FileDeletionScope.ANALYSIS_HISTORY_ONLY)
        assertTrue(historyOnlyRes is Outcome.Success)
        assertEquals("Analysis history deleted.", (historyOnlyRes as Outcome.Success).value.userMessage)
        assertNull(fileRepo.observeAnalysisById("an-1").first())

        // Sample 2: combined delete removes both file and history
        val tempFile2 = File(quarantineDir, "sample2.bin").apply { writeText("world") }
        val rec2 = buildAnalysisRecord("an-2", "s-2", "sample2.bin", Verdict.SUSPICIOUS, "b".repeat(64), storedPath = "sample2.bin")
        fileRepo.saveAnalysisBundle(rec2, buildFileEvent("ev-2", "b".repeat(64), "Checked sample2.bin", AlertState.OPEN))

        val bothRes = deleteUseCase.delete("s-2", FileDeletionScope.FILE_AND_HISTORY)
        assertTrue(bothRes is Outcome.Success)
        assertEquals("File and analysis history deleted.", (bothRes as Outcome.Success).value.userMessage)
        assertFalse(tempFile2.exists())
        assertNull(fileRepo.observeAnalysisById("an-2").first())
    }

    @Test
    fun activityScreen_filtersAllSixCategoriesWithoutDuplicatesOrUnfinishedPlaceholder() = runBlocking<Unit> {
        val store = DiskTestSampleStore(quarantineDir)
        val fileRepo = RoomFileAnalysisRepository(db, store)
        val eventRepo = RoomEventRepository(db, SystemSentinelClock())
        val caseRepo = RoomCaseRepository(db)

        val fileRec = buildAnalysisRecord("an-act-1", "s-act-1", "contract.pdf", Verdict.SUSPICIOUS, "c".repeat(64))
        fileRepo.saveAnalysisBundle(
            fileRec,
            buildFileEvent("ev-file-dup", "c".repeat(64), "Checked contract.pdf — Suspicious", AlertState.OPEN)
        )

        val now = System.currentTimeMillis()
        db.securityEventDao().insertEvent(
            SecurityEventEntity(
                id = "ev-link-1",
                type = "URL_ANALYSIS",
                sourceModule = SourceModule.URL.name,
                occurredAtUtcMs = now - 10_000,
                lastOccurredAtUtcMs = now - 10_000,
                recordedAtUtcMs = now - 10_000,
                occurrenceCount = 1,
                severity = Severity.MEDIUM.name,
                confidence = Confidence.HIGH.name,
                summary = "Checked link login-verify.example — Suspicious",
                summaryParamsJson = "{}",
                entityKind = "URL_SCAN",
                entityRef = "url-scan-77",
                provenanceJson = "{}",
                mode = EventMode.MANUAL.name,
                alertState = AlertState.OPEN.name,
                alertUpdatedAtUtcMs = now - 10_000,
                dedupeKey = null
            )
        )
        db.securityEventDao().insertEvent(
            SecurityEventEntity(
                id = "ev-net-1",
                type = "DNS_POLICY_BLOCK_TEST",
                sourceModule = SourceModule.NETWORK.name,
                occurredAtUtcMs = now - 20_000,
                lastOccurredAtUtcMs = now - 20_000,
                recordedAtUtcMs = now - 20_000,
                occurrenceCount = 1,
                severity = Severity.MEDIUM.name,
                confidence = Confidence.HIGH.name,
                summary = "DNS policy matched blocked domain bad.example",
                summaryParamsJson = "{}",
                entityKind = "DNS_OBSERVATION",
                entityRef = "dns-1",
                provenanceJson = "{}",
                mode = EventMode.MANUAL.name,
                alertState = AlertState.NONE.name,
                alertUpdatedAtUtcMs = null,
                dedupeKey = null
            )
        )

        val vm = CasesViewModel(caseRepo, fileRepo, eventRepo)
        var openedFileId: String? = null
        var openedLinkId: String? = null

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                CasesScreen(
                    viewModel = vm,
                    onOpenAnalysisDetail = { openedFileId = it },
                    onOpenLinkCheck = { openedLinkId = it }
                )
            }
        }

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithText("contract.pdf").fetchSemanticsNodes().isNotEmpty()
        }

        // Unfinished empty Saved investigations placeholder must not appear
        composeRule.onNodeWithText("Saved investigations").assertDoesNotExist()
        // File appears exactly once (no duplicate from FILE SecurityEvent)
        composeRule.onAllNodesWithText("contract.pdf").assertCountEquals(1)

        // Tap file item navigates directly to analysis detail
        composeRule.onNodeWithTag("activity_file_card_an-act-1").performClick()
        assertEquals("an-act-1", openedFileId)

        // Switch to Links checked filter and verify link item opens
        composeRule.onNodeWithTag("activity_filter_row").performScrollToNode(hasTestTag("activity_filter_links"))
        composeRule.onNodeWithTag("activity_filter_links").performClick()
        composeRule.onNodeWithText("Checked link login-verify.example — Suspicious").assertIsDisplayed()
        composeRule.onNodeWithTag("activity_event_card_ev-link-1").performClick()
        assertEquals("url-scan-77", openedLinkId)

        // Switch to Network activity filter
        composeRule.onNodeWithTag("activity_filter_row").performScrollToNode(hasTestTag("activity_filter_network"))
        composeRule.onNodeWithTag("activity_filter_network").performClick()
        composeRule.onNodeWithText("DNS policy matched blocked domain bad.example").assertIsDisplayed()

        // Switch to Device checks filter (shows truthful empty state, never "coming later")
        composeRule.onNodeWithTag("activity_filter_row").performScrollToNode(hasTestTag("activity_filter_device"))
        composeRule.onNodeWithTag("activity_filter_device").performClick()
        composeRule.onNodeWithText("No device checks yet").assertIsDisplayed()
    }

    @Test
    fun settingsScreen_discreteStorageChipsPersistAndSingleAboutSection() {
        val fakeSettings = InMemorySettingsRepository()
        val vm = SettingsViewModel(
            settingsRepository = fakeSettings,
            wipeAllData = WipeAllDataUseCase(
                maintenanceRepository = object : MaintenanceRepository {
                    override suspend fun wipeAllLocalData(): WipeReport =
                        WipeReport(0, databaseCleared = true, settingsReset = true)
                },
                dispatchers = DefaultDispatcherProvider()
            )
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                SettingsScreen(viewModel = vm)
            }
        }

        // Scroll to Storage and test discrete chips
        composeRule.onNodeWithTag("settings_screen").performScrollToNode(hasTestTag("import_cap_chip_100"))
        composeRule.onNodeWithTag("import_cap_chip_100").performClick()
        composeRule.onNodeWithTag("retention_chip_14").performClick()

        composeRule.waitUntil(timeoutMillis = 3_000) {
            fakeSettings.current.importCapMiB == 100 && fakeSettings.current.quarantineRetentionDays == 14
        }
        assertEquals(100, fakeSettings.current.importCapMiB)
        assertEquals(14, fakeSettings.current.quarantineRetentionDays)

        // Test singular "1 day"
        composeRule.onNodeWithTag("retention_chip_1").performClick()
        composeRule.waitUntil(timeoutMillis = 3_000) {
            fakeSettings.current.quarantineRetentionDays == 1
        }
        composeRule.onNodeWithTag("settings_retention_value").assertIsDisplayed()

        // Scroll to About and confirm strictly ONE About section exists
        composeRule.onNodeWithTag("settings_screen").performScrollToNode(hasTestTag("settings_about_section"))
        composeRule.onAllNodesWithText("About").assertCountEquals(1)
    }

    @Test
    fun entropyAnalyzer_computesRealByteClassProfileAndHandlesEmptyInput() {
        val sample = byteArrayOf(
            'H'.code.toByte(), 'i'.code.toByte(), ' '.code.toByte(), '\n'.code.toByte(),
            0x00, 0x00, 0xFF.toByte(), 0x80.toByte(), 0x01
        )
        val res = EntropyAnalyzer.analyze(
            input = ByteArrayInputStream(sample),
            totalFileBytes = sample.size.toLong(),
            detectedType = FileType.TEXT_UTF8
        )
        assertEquals(2L, res.byteClassProfile.printableAsciiBytes)
        assertEquals(2L, res.byteClassProfile.whitespaceBytes)
        assertEquals(2L, res.byteClassProfile.nullBytes)
        assertEquals(3L, res.byteClassProfile.binaryControlBytes)
        assertEquals(sample.size.toLong(), res.byteClassProfile.totalBytes)

        val empty = EntropyAnalyzer.analyze(
            input = ByteArrayInputStream(ByteArray(0)),
            totalFileBytes = 0L,
            detectedType = FileType.UNKNOWN_BINARY
        )
        assertEquals(0L, empty.byteClassProfile.totalBytes)
        assertTrue(empty.blocks.isEmpty())
    }

    @Test
    fun fileAnalysisDetailScreen_showsMetadataVisualAndTwoOptionDeleteDialog() = runBlocking<Unit> {
        val store = DiskTestSampleStore(quarantineDir)
        val fileRepo = RoomFileAnalysisRepository(db, store)
        val finding = buildFinding(
            id = "f-ext-1",
            code = "FILE_EXT_MISMATCH",
            module = SourceModule.FILE,
            subjectKind = "FILE_ANALYSIS",
            subjectId = "an-detail-1",
            title = "File extension does not match contents",
            explanation = "File ends in .pdf but starts with ZIP/APK bytes."
        )
        val rec = buildAnalysisRecord(
            id = "an-detail-1",
            sampleId = "s-detail-1",
            fileName = "invoice.pdf",
            verdict = Verdict.SUSPICIOUS,
            sha256 = "d".repeat(64),
            storedPath = "invoice.bin",
            findings = listOf(finding)
        )
        fileRepo.saveAnalysisBundle(rec, buildFileEvent("ev-detail-1", "d".repeat(64), "Checked invoice.pdf", AlertState.OPEN))

        val fakeSettings = InMemorySettingsRepository()
        val dispatchers = DefaultDispatcherProvider()
        val vm = FileSleuthViewModel(
            fileRepository = fileRepo,
            settingsRepository = fakeSettings,
            importAndAnalyzeFile = ImportAndAnalyzeFileUseCase(
                sampleStore = store,
                fileRepository = fileRepo,
                settingsRepository = fakeSettings,
                clock = SystemSentinelClock(),
                dispatchers = dispatchers
            ),
            deleteFileSample = DeleteFileSampleUseCase(store, fileRepo, dispatchers)
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                FileAnalysisDetailScreen(
                    analysisId = "an-detail-1",
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("file_metadata_overview_card").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("file_metadata_overview_card").assertIsDisplayed()
        composeRule.onNodeWithTag("file_detail_list").performScrollToNode(hasTestTag("file_findings_severity_chart"))
        composeRule.onNodeWithTag("file_findings_severity_chart").assertIsDisplayed()

        // Open delete dialog and verify both deletion options appear
        composeRule.onNodeWithTag("detail_delete_button").performClick()
        composeRule.onNodeWithTag("detail_confirm_delete_temp_only_button").assertIsDisplayed()
        composeRule.onNodeWithTag("detail_confirm_delete_button").assertIsDisplayed()
    }

    @Test
    fun phishLensScreen_rendersUrlAnatomyAndRedirectChainTimeline() {
        val urlRepo = RoomUrlScanRepository(db)
        val dispatchers = DefaultDispatcherProvider()
        val clock = SystemSentinelClock()
        val scan = UrlScanRecord(
            id = "scan-vis-1",
            scannedAtUtcMs = System.currentTimeMillis(),
            source = UrlScanSource.MANUAL_INPUT,
            rawUrlRedacted = "https://login.verify.example.com:8443/account?token=[REDACTED]",
            normalizedUrl = "https://login.verify.example.com:8443/account",
            scheme = "https",
            host = "login.verify.example.com",
            asciiHost = "login.verify.example.com",
            displayHost = "login.verify.example.com",
            verdict = Verdict.SUSPICIOUS,
            findings = listOf(
                buildFinding(
                    id = "uf-1",
                    code = "URL_NON_STANDARD_PORT",
                    module = SourceModule.URL,
                    subjectKind = "URL_SCAN",
                    subjectId = "scan-vis-1",
                    title = "Unusual port number",
                    explanation = "Uses port 8443."
                )
            ),
            checksRun = listOf("Offline URL structure check"),
            checksNotRun = emptyList(),
            safeFetchSummary = SafeFetchSummary(
                attempted = true,
                completed = true,
                finalUrl = "https://dest.example.org/landing",
                finalHost = "dest.example.org",
                httpStatusCode = 200,
                contentType = "text/html",
                pageTitle = "Landing",
                resolvedIp = "93.184.216.34",
                redirectChain = listOf(
                    RedirectHop(
                        url = "https://login.verify.example.com:8443/account",
                        statusCode = 302,
                        resolvedIp = "93.184.216.34"
                    ),
                    RedirectHop(
                        url = "https://dest.example.org/landing",
                        statusCode = 200,
                        resolvedIp = "93.184.216.34"
                    )
                )
            ),
            isIdn = false,
            isShortener = false,
            isIpLiteral = false
        )

        val vm = PhishLensViewModel(
            analyzeUrl = AnalyzeUrlUseCase(
                urlScanRepository = urlRepo,
                reputationProviders = emptyList(),
                safeFetcher = object : LinkSafeFetcher {
                    override suspend fun inspectDestination(url: String): SafeFetchSummary = SafeFetchSummary()
                },
                clock = clock,
                dispatchers = dispatchers
            ),
            observeUrlScans = ObserveUrlScansUseCase(urlRepo),
            deleteUrlScan = DeleteUrlScanUseCase(urlRepo, dispatchers)
        )
        vm.selectScan(scan)

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                PhishLensScreen(viewModel = vm)
            }
        }

        composeRule.onNodeWithTag("phishlens_screen").performScrollToNode(hasTestTag("phishlens_url_structure_card"))
        composeRule.onNodeWithTag("phishlens_url_structure_card").assertIsDisplayed()
        composeRule.onNodeWithTag("phishlens_screen").performScrollToNode(hasTestTag("phishlens_indicators_card"))
        composeRule.onNodeWithTag("phishlens_severity_chart").assertIsDisplayed()
        composeRule.onNodeWithTag("phishlens_screen").performScrollToNode(hasTestTag("phishlens_live_summary_card"))
        composeRule.onNodeWithTag("phishlens_redirect_timeline").assertIsDisplayed()
        composeRule.onNodeWithText("Redirect chain (2 steps)").assertIsDisplayed()
    }

    @Test
    fun netWatchScreen_rendersRealDomainStatsAndTimelineCharts() = runBlocking<Unit> {
        val netRepo = RoomNetWatchRepository(db)
        val dispatchers = DefaultDispatcherProvider()
        val now = System.currentTimeMillis()
        val clock = object : SentinelClock { override fun nowUtcMs(): Long = now }

        netRepo.recordDnsPolicyEvaluation(
            id = "obs-1",
            decision = DnsPolicyDecision("phish.example", DnsPolicyAction.BLOCK_USER_LIST, "phish.example", "Blocked"),
            qtype = 1,
            observedAtUtcMs = now - 2_000,
            modeLabel = "Offline policy check"
        )
        netRepo.recordDnsPolicyEvaluation(
            id = "obs-2",
            decision = DnsPolicyDecision("example.org", DnsPolicyAction.ALLOW, null, "Allowed"),
            qtype = 1,
            observedAtUtcMs = now - 1_000,
            modeLabel = "Offline policy check"
        )

        val topStats = netRepo.observeTopDomainStats(limit = 6).first()
        assertEquals(2, topStats.size)
        assertTrue(topStats.any { it.domain == "phish.example" && it.totalCount == 1 && it.blockedCount == 1 })
        assertTrue(topStats.any { it.domain == "example.org" && it.totalCount == 1 && it.blockedCount == 0 })

        val vm = NetWatchViewModel(
            refreshNetworkOverview = RefreshNetworkOverviewUseCase(
                connectivityInspector = object : ConnectivityInspector {
                    override fun inspectCurrentNetwork(): NetworkConnectivitySnapshot = NetworkConnectivitySnapshot(
                        isConnected = true,
                        isValidated = true,
                        isMetered = false,
                        transports = listOf(NetworkTransportType.WIFI),
                        primaryTransport = NetworkTransportType.WIFI,
                        hasActiveOtherVpn = false,
                        dnsServers = listOf("1.1.1.1"),
                        privateDnsMode = PrivateDnsMode.OPPORTUNISTIC,
                        privateDnsServerName = null,
                        interfaceName = "wlan0",
                        observedAtUtcMs = now
                    )
                },
                repository = netRepo,
                dispatchers = dispatchers
            ),
            addSecurityBlockedDomain = AddSecurityBlockedDomainUseCase(netRepo, clock, dispatchers),
            removeSecurityBlockedDomain = RemoveSecurityBlockedDomainUseCase(netRepo, dispatchers),
            evaluateDnsPolicy = EvaluateDnsPolicyUseCase(netRepo, clock, dispatchers),
            repository = netRepo
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                NetWatchScreen(viewModel = vm)
            }
        }

        composeRule.onNodeWithTag("netwatch_screen").performScrollToNode(hasTestTag("netwatch_visualizations_card"))
        composeRule.onNodeWithTag("netwatch_blocked_stats_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("netwatch_dns_timeline").assertIsDisplayed()
        composeRule.onNodeWithTag("netwatch_top_domains_chart").assertIsDisplayed()
        composeRule.onNodeWithText("phish.example").assertIsDisplayed()
    }

    private fun buildFinding(
        id: String,
        code: String,
        module: SourceModule,
        subjectKind: String,
        subjectId: String,
        title: String,
        explanation: String
    ): Finding = Finding(
        id = id,
        code = code,
        catalogVersion = 1,
        module = module,
        subjectKind = subjectKind,
        subjectId = subjectId,
        severity = Severity.MEDIUM,
        confidence = Confidence.HIGH,
        evidenceClass = EvidenceClass.HEURISTIC,
        category = FindingCategory.STRUCTURE,
        title = title,
        explanation = explanation,
        params = emptyMap(),
        evidence = emptyList(),
        ruleId = "RULE_$code",
        engineVersion = "1.0.0",
        createdAtUtcMs = System.currentTimeMillis()
    )

    private fun buildFileEvent(
        id: String,
        sha256: String,
        summary: String,
        alertState: AlertState
    ): SecurityEvent {
        val now = System.currentTimeMillis()
        return SecurityEvent(
            id = id,
            type = if (alertState == AlertState.OPEN) "FILE_SUSPICIOUS_STRUCTURE" else "FILE_ANALYZED",
            sourceModule = SourceModule.FILE,
            occurredAtUtcMs = now,
            lastOccurredAtUtcMs = now,
            recordedAtUtcMs = now,
            occurrenceCount = 1,
            severity = if (alertState == AlertState.OPEN) Severity.MEDIUM else Severity.INFO,
            confidence = Confidence.HIGH,
            summary = summary,
            entityKind = "FILE_SHA256",
            entityRef = sha256,
            mode = EventMode.IMPORTED,
            alertState = alertState,
            dedupeKey = null
        )
    }

    private fun buildAnalysisRecord(
        id: String,
        sampleId: String,
        fileName: String,
        verdict: Verdict,
        sha256: String,
        storedPath: String? = "quarantine/$sampleId.bin",
        findings: List<Finding> = emptyList()
    ): FileAnalysisRecord {
        val now = System.currentTimeMillis()
        return FileAnalysisRecord(
            id = id,
            sample = FileSample(
                id = sampleId,
                sha256 = sha256,
                sha1 = "e".repeat(40),
                md5 = "f".repeat(32),
                sizeBytes = 2048L,
                detectedType = FileType.PDF,
                signatureLabel = "PDF header",
                magicHexPreview = "25 50 44 46",
                detectionConfidence = Confidence.HIGH,
                declaredMime = "application/pdf",
                firstOriginalName = fileName,
                origin = "SAF_PICKER",
                importedAtUtcMs = now,
                storedPath = storedPath,
                storedUntilUtcMs = now + 86_400_000L,
                pinned = false
            ),
            startedAtUtcMs = now,
            completedAtUtcMs = now,
            status = AnalysisStatus.COMPLETE,
            verdict = verdict,
            isolationMode = IsolationMode.RESTRICTED_GENERIC,
            engineVersion = "1.0.0",
            rulesetVersion = "none",
            checksRun = listOf("Magic-byte file identification", "Cryptographic hashing"),
            checksNotRun = emptyList(),
            limitsHit = emptyList(),
            findings = findings
        )
    }

    private class DiskTestSampleStore(private val rootDir: File) : SampleQuarantineStore {
        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> = Outcome.Failure(DomainError.Unexpected("unused"))

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean {
            val f = File(rootDir, relativePath)
            return f.exists() && f.delete()
        }

        override suspend fun deleteAllQuarantineFiles(): Int {
            val files = rootDir.listFiles().orEmpty()
            files.forEach { it.deleteRecursively() }
            return files.size
        }

        override fun quarantineFileExists(relativePath: String): Boolean =
            File(rootDir, relativePath).exists()
    }

    private class InMemorySettingsRepository : SettingsRepository {
        private val state = MutableStateFlow(AppSettings())
        val current: AppSettings get() = state.value
        override val settings: Flow<AppSettings> = state
        override suspend fun setThemePreference(preference: ThemePreference) {
            state.value = state.value.copy(themePreference = preference)
        }
        override suspend fun setImportCapMiB(capMiB: Int) {
            state.value = state.value.copy(importCapMiB = capMiB)
        }
        override suspend fun setQuarantineRetentionDays(days: Int) {
            state.value = state.value.copy(quarantineRetentionDays = days)
        }
        override suspend fun resetToDefaults() {
            state.value = AppSettings()
        }
    }
}
