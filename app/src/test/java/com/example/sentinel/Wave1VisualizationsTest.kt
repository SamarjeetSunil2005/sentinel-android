package com.example.sentinel

import android.content.Context
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.DeviceAuditEntity
import com.example.sentinel.data.local.db.entity.FileAnalysisEntity
import com.example.sentinel.data.local.db.entity.FileSampleEntity
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import com.example.sentinel.data.local.db.entity.UrlScanEntity
import com.example.sentinel.data.repository.RoomDeviceAuditRepository
import com.example.sentinel.data.repository.RoomEventRepository
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.data.repository.RoomUrlScanRepository
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.DashboardSummary
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.platform.LinkSafeFetcher
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.DiagnosticLogFilter
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.DiagnosticsRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationFilter
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.domain.repository.QuarantineDirStatus
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.BuildDiagnosticExportUseCase
import com.example.sentinel.domain.usecase.DeleteUrlScanUseCase
import com.example.sentinel.domain.usecase.ObserveActivityTrendUseCase
import com.example.sentinel.domain.usecase.ObserveUrlScansUseCase
import com.example.sentinel.domain.usecase.RunRetentionCleanupUseCase
import com.example.sentinel.domain.usecase.RunSelfTestUseCase
import com.example.sentinel.domain.usecase.VerifyAuditChainUseCase
import com.example.sentinel.engine.analytics.ActivityTrendAggregator
import com.example.sentinel.engine.analytics.ActivityTrendRange
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.AuditChainStatus
import com.example.sentinel.engine.diagnostics.AuditChainVerification
import com.example.sentinel.engine.diagnostics.AuditLogRecord
import com.example.sentinel.engine.diagnostics.DiagnosticLogEntry
import com.example.sentinel.engine.diagnostics.LoggingCompleteness
import com.example.sentinel.engine.diagnostics.OperationDetail
import com.example.sentinel.engine.diagnostics.OperationRun
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationStep
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.OperationWaterfallCalculator
import com.example.sentinel.engine.diagnostics.RetentionCleanupResult
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.diagnostics.StorageDiagnosticsSummary
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.url.SafeFetchSummary
import com.example.sentinel.engine.url.SignalProvenance
import com.example.sentinel.engine.url.UrlExplainabilityBuilder
import com.example.sentinel.engine.url.UrlScanRecord
import com.example.sentinel.engine.url.UrlScanSource
import com.example.sentinel.feature.cases.buildUnifiedTimeline
import com.example.sentinel.feature.dashboard.DashboardContent
import com.example.sentinel.feature.dashboard.DashboardUiState
import com.example.sentinel.feature.diagnostics.DiagnosticsViewModel
import com.example.sentinel.feature.diagnostics.OperationDetailScreen
import com.example.sentinel.feature.phishlens.PhishLensScreen
import com.example.sentinel.feature.phishlens.PhishLensViewModel
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.time.LocalDate
import java.time.ZoneId
import java.time.ZonedDateTime
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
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

import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.feature.cases.ActivityFilter
import com.example.sentinel.feature.cases.ActivityTimelineItem

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp")
class Wave1VisualizationsTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var db: SentinelDatabase

    private fun fixedClock(nowMs: Long) = object : SentinelClock {
        override fun nowUtcMs(): Long = nowMs
        override fun monotonicNanos(): Long = nowMs * 1_000_000L
    }

    private val stubSampleStore = object : SampleQuarantineStore {
        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> = throw UnsupportedOperationException()

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean = true
        override suspend fun deleteAllQuarantineFiles(): Int = 0
        override fun quarantineFileExists(relativePath: String): Boolean = false
    }

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun tearDown() {
        db.close()
    }

    // =========================================================================
    // V1 — ActivityTrendAggregator & Room range queries
    // =========================================================================

    @Test
    fun v1_aggregatorBucketsAcrossMidnightAndDstWithoutDoubleCounting() {
        val laZone = ZoneId.of("America/Los_Angeles")
        // Spring forward DST date in US Pacific: 2026-03-08 (23-hour local day)
        val nowZdt = ZonedDateTime.of(2026, 3, 10, 14, 0, 0, 0, laZone)
        val nowMs = nowZdt.toInstant().toEpochMilli()

        val dstDayMorning = ZonedDateTime.of(2026, 3, 8, 1, 30, 0, 0, laZone).toInstant().toEpochMilli()
        val dstDayLateNight = ZonedDateTime.of(2026, 3, 8, 23, 59, 0, 0, laZone).toInstant().toEpochMilli()
        val nextDayJustAfterMidnight = ZonedDateTime.of(2026, 3, 9, 0, 1, 0, 0, laZone).toInstant().toEpochMilli()
        val outOfWindow = ZonedDateTime.of(2026, 3, 1, 12, 0, 0, 0, laZone).toInstant().toEpochMilli()

        val report = ActivityTrendAggregator.aggregate(
            nowUtcMs = nowMs,
            range = ActivityTrendRange.SEVEN_DAYS,
            zoneId = laZone,
            fileAnalysisTimestampsUtcMs = listOf(dstDayMorning, dstDayLateNight, outOfWindow),
            urlScanTimestampsUtcMs = listOf(nextDayJustAfterMidnight),
            deviceAuditTimestampsUtcMs = listOf(dstDayMorning),
            alertEventTimestampsUtcMs = listOf(dstDayMorning),
            retainedDeviceAuditCount = 10
        )

        assertEquals(7, report.buckets.size)
        assertEquals(2, report.totalFileChecks)
        assertEquals(1, report.totalLinkChecks)
        assertEquals(1, report.totalDeviceAudits)
        assertEquals(1, report.totalAlerts)
        // Alerts are NOT added into totalChecks (preventing double counting with file/link/device runs)
        assertEquals(4, report.totalChecks)
        assertNotNull(report.partialRetentionNotice)

        val dstBucket = report.buckets.first { it.localDateIso == "2026-03-08" }
        assertEquals(2, dstBucket.fileChecks)
        assertEquals(0, dstBucket.linkChecks)
        assertEquals(1, dstBucket.deviceAudits)
        assertEquals(1, dstBucket.securityAlerts)
        assertEquals(3, dstBucket.totalChecks)

        val nextBucket = report.buckets.first { it.localDateIso == "2026-03-09" }
        assertEquals(0, nextBucket.fileChecks)
        assertEquals(1, nextBucket.linkChecks)
    }

    @Test
    fun v1_aggregatorHandlesFallBackDst25HourDay() {
        val laZone = ZoneId.of("America/Los_Angeles")
        // Fall-back DST date in US Pacific: 2026-11-01 (25-hour local day)
        val nowZdt = ZonedDateTime.of(2026, 11, 2, 10, 0, 0, 0, laZone)
        val nowMs = nowZdt.toInstant().toEpochMilli()

        val firstOneAm = ZonedDateTime.of(2026, 11, 1, 1, 15, 0, 0, laZone).toInstant().toEpochMilli()
        val afterFallBack = firstOneAm + 3_600_000L // second 1:15 AM local time

        val report = ActivityTrendAggregator.aggregate(
            nowUtcMs = nowMs,
            range = ActivityTrendRange.SEVEN_DAYS,
            zoneId = laZone,
            fileAnalysisTimestampsUtcMs = listOf(firstOneAm, afterFallBack),
            urlScanTimestampsUtcMs = emptyList(),
            deviceAuditTimestampsUtcMs = emptyList(),
            alertEventTimestampsUtcMs = emptyList()
        )

        assertEquals(7, report.buckets.size)
        val fallBackBucket = report.buckets.first { it.localDateIso == "2026-11-01" }
        assertEquals(2, fallBackBucket.fileChecks)
        assertNull(report.partialRetentionNotice)
    }

    @Test
    fun v1_roomBoundedQueriesExcludeNoneAlertsAndOutOfRangeRows() = runBlocking {
        val zone = ZoneId.of("UTC")
        val nowMs = ZonedDateTime.of(2026, 6, 15, 12, 0, 0, 0, zone).toInstant().toEpochMilli()
        val twoDaysAgo = nowMs - 2L * 86_400_000L
        val twentyDaysAgo = nowMs - 20L * 86_400_000L

        db.fileSleuthDao().insertSample(
            FileSampleEntity(
                id = "sample-1",
                sha256 = "aa",
                sha1 = "bb",
                md5 = "cc",
                sizeBytes = 64,
                detectedType = "UNKNOWN",
                signatureLabel = "Binary",
                magicHexPreview = "00 01",
                detectionConfidence = "LOW",
                declaredMime = "application/octet-stream",
                firstOriginalName = "a.bin",
                origin = "SAF_PICKER",
                importedAtUtcMs = twoDaysAgo,
                storedPath = "/tmp/q1",
                storedUntilUtcMs = nowMs + 86_400_000L,
                pinned = false
            )
        )
        db.fileSleuthDao().insertAnalysis(
            FileAnalysisEntity(
                id = "fa-in",
                sampleId = "sample-1",
                startedAtUtcMs = twoDaysAgo,
                completedAtUtcMs = twoDaysAgo + 10,
                status = "COMPLETE",
                verdict = "NOT_FLAGGED",
                isolationMode = "RESTRICTED_GENERIC",
                engineVersion = "1.0",
                rulesetVersion = "none",
                checksRunJoined = "",
                checksNotRunJoined = "",
                limitsHitJson = "[]",
                stageTimingsJson = "{}",
                reportJson = "{}"
            )
        )
        db.fileSleuthDao().insertAnalysis(
            FileAnalysisEntity(
                id = "fa-old",
                sampleId = "sample-1",
                startedAtUtcMs = twentyDaysAgo,
                completedAtUtcMs = twentyDaysAgo + 10,
                status = "COMPLETE",
                verdict = "NOT_FLAGGED",
                isolationMode = "RESTRICTED_GENERIC",
                engineVersion = "1.0",
                rulesetVersion = "none",
                checksRunJoined = "",
                checksNotRunJoined = "",
                limitsHitJson = "[]",
                stageTimingsJson = "{}",
                reportJson = "{}"
            )
        )
        db.urlScanDao().insertScan(
            UrlScanEntity(
                id = "url-1",
                scannedAtUtcMs = twoDaysAgo,
                source = "MANUAL_INPUT",
                rawUrlRedacted = "https://example.com/",
                normalizedUrl = "https://example.com/",
                scheme = "https",
                host = "example.com",
                asciiHost = "example.com",
                displayHost = "example.com",
                verdict = "NOT_FLAGGED",
                checksRunJoined = "",
                checksNotRunJoined = "",
                safeFetchAttempted = false,
                safeFetchCompleted = false,
                safeFetchBlocked = false,
                safeFetchBlockReason = null,
                safeFetchFinalUrl = null,
                safeFetchFinalHost = null,
                safeFetchResolvedIp = null,
                safeFetchStatusCode = null,
                safeFetchContentType = null,
                safeFetchPageTitle = null,
                safeFetchError = null,
                isIdn = false,
                isShortener = false,
                isIpLiteral = false
            )
        )
        db.deviceAuditDao().insertAudit(
            DeviceAuditEntity(
                id = "da-1",
                startedAtUtcMs = twoDaysAgo,
                completedAtUtcMs = twoDaysAgo + 50,
                completeness = "COMPLETE",
                completenessReason = "All visible",
                androidVersion = "15",
                apiLevel = 35,
                securityPatch = "2026-06-01",
                screenLockSecure = true,
                biometricStatus = "ENROLLED",
                appsReviewedCount = 5,
                findingsCount = 1,
                attentionFindingCount = 1,
                specialAccessAppsCount = 0,
                postureChecksJson = "[]",
                diffJson = null
            )
        )
        db.securityEventDao().insertEvent(
            SecurityEventEntity(
                id = "ev-alert",
                type = "FILE_ANALYSIS",
                sourceModule = "FILE",
                occurredAtUtcMs = twoDaysAgo,
                lastOccurredAtUtcMs = twoDaysAgo,
                recordedAtUtcMs = twoDaysAgo,
                occurrenceCount = 1,
                severity = "HIGH",
                confidence = "MEDIUM",
                summary = "Alert event",
                summaryParamsJson = "{}",
                entityKind = "FILE",
                entityRef = "fa-in",
                provenanceJson = "{}",
                mode = "IMPORTED",
                alertState = "NEW",
                alertUpdatedAtUtcMs = twoDaysAgo,
                dedupeKey = "dedupe-alert"
            )
        )
        db.securityEventDao().insertEvent(
            SecurityEventEntity(
                id = "ev-none",
                type = "FILE_ANALYSIS",
                sourceModule = "FILE",
                occurredAtUtcMs = twoDaysAgo,
                lastOccurredAtUtcMs = twoDaysAgo,
                recordedAtUtcMs = twoDaysAgo,
                occurrenceCount = 1,
                severity = "INFO",
                confidence = "LOW",
                summary = "Routine file check",
                summaryParamsJson = "{}",
                entityKind = "FILE",
                entityRef = "fa-in",
                provenanceJson = "{}",
                mode = "IMPORTED",
                alertState = "NONE",
                alertUpdatedAtUtcMs = null,
                dedupeKey = "dedupe-none"
            )
        )

        val clock = fixedClock(nowMs)
        val useCase = ObserveActivityTrendUseCase(
            fileRepository = RoomFileAnalysisRepository(db, stubSampleStore),
            urlScanRepository = RoomUrlScanRepository(db),
            deviceAuditRepository = RoomDeviceAuditRepository(db),
            eventRepository = RoomEventRepository(db, clock),
            clock = clock,
            zoneIdProvider = { zone }
        )

        val report7d = useCase(ActivityTrendRange.SEVEN_DAYS).first()
        assertEquals(1, report7d.totalFileChecks)
        assertEquals(1, report7d.totalLinkChecks)
        assertEquals(1, report7d.totalDeviceAudits)
        assertEquals(1, report7d.totalAlerts)

        val report30d = useCase(ActivityTrendRange.THIRTY_DAYS).first()
        assertEquals(2, report30d.totalFileChecks)
    }

    @Test
    fun v1_homeTrendCardTogglesRangeAndDrillsDownIntoDateFilteredActivity() {
        val zone = ZoneId.systemDefault()
        val nowMs = System.currentTimeMillis()
        val todayIso = LocalDate.now(zone).toString()

        val report7d = ActivityTrendAggregator.aggregate(
            nowUtcMs = nowMs,
            range = ActivityTrendRange.SEVEN_DAYS,
            zoneId = zone,
            fileAnalysisTimestampsUtcMs = listOf(nowMs),
            urlScanTimestampsUtcMs = listOf(nowMs),
            deviceAuditTimestampsUtcMs = emptyList(),
            alertEventTimestampsUtcMs = listOf(nowMs)
        )

        val selectedDayState = mutableStateOf<String?>(null)
        val rangeState = mutableStateOf(ActivityTrendRange.SEVEN_DAYS)
        var drilledDateIso: String? = null

        composeRule.setContent {
            SentinelTheme {
                DashboardContent(
                    summary = DashboardSummary(
                        analyzedFileCount = 1,
                        openAlertCount = 1,
                        openCaseCount = 0,
                        recentEvents = emptyList(),
                        latestFileAnalysis = null,
                        capabilities = emptyList()
                    ),
                    selectedTrendRange = rangeState.value,
                    activityTrend = report7d,
                    selectedTrendDayIso = selectedDayState.value,
                    onOpenAnalyze = {},
                    onOpenProtect = {},
                    onOpenActivity = {},
                    onOpenAnalysisDetail = {},
                    onOpenActivityForDate = { drilledDateIso = it },
                    onSelectTrendRange = { rangeState.value = it },
                    onSelectTrendDay = { bucket -> selectedDayState.value = bucket.localDateIso }
                )
            }
        }

        composeRule.onNodeWithTag("home_screen")
            .performScrollToNode(hasTestTag("home_activity_trend_card"))
        composeRule.onNodeWithTag("home_activity_trend_card").assertIsDisplayed()

        // Toggle 30-day chip
        composeRule.onNodeWithTag("home_trend_range_30d").performClick()
        assertEquals(ActivityTrendRange.THIRTY_DAYS, rangeState.value)

        // Tap today's bar to open day breakdown and trigger Activity drill-down
        composeRule.onNodeWithTag("home_trend_day_$todayIso").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("home_screen")
            .performScrollToNode(hasTestTag("home_trend_selected_day_panel"))
        composeRule.onNodeWithTag("home_trend_selected_day_panel").assertIsDisplayed()
        composeRule.onNodeWithTag("home_trend_open_activity_button").performClick()
        assertEquals(todayIso, drilledDateIso)

        // Verify unified Activity timeline date filter keeps only matching local day
        val yesterdayMs = nowMs - 86_400_000L
        val sampleToday = FileSample(
            id = "s1", sha256 = "a", sha1 = "b", md5 = "c", sizeBytes = 12,
            detectedType = FileType.PDF, signatureLabel = "PDF", magicHexPreview = "25 50 44 46",
            detectionConfidence = Confidence.HIGH, declaredMime = "application/pdf",
            firstOriginalName = "today.pdf", origin = "SAF_PICKER", importedAtUtcMs = nowMs,
            storedPath = "/tmp/1", storedUntilUtcMs = nowMs + 1000, pinned = false
        )
        val sampleYesterday = sampleToday.copy(id = "s2", sha256 = "a2", firstOriginalName = "old.pdf", importedAtUtcMs = yesterdayMs)
        val timeline = buildUnifiedTimeline(
            fileAnalyses = listOf(
                FileAnalysisRecord(
                    id = "fa-today",
                    sample = sampleToday,
                    startedAtUtcMs = nowMs,
                    completedAtUtcMs = nowMs + 5,
                    status = AnalysisStatus.COMPLETE,
                    verdict = Verdict.NOT_FLAGGED,
                    isolationMode = IsolationMode.RESTRICTED_GENERIC,
                    engineVersion = "1.0",
                    rulesetVersion = "none",
                    checksRun = emptyList(),
                    checksNotRun = emptyList(),
                    limitsHit = emptyList(),
                    findings = emptyList()
                ),
                FileAnalysisRecord(
                    id = "fa-yesterday",
                    sample = sampleYesterday,
                    startedAtUtcMs = yesterdayMs,
                    completedAtUtcMs = yesterdayMs + 5,
                    status = AnalysisStatus.COMPLETE,
                    verdict = Verdict.NOT_FLAGGED,
                    isolationMode = IsolationMode.RESTRICTED_GENERIC,
                    engineVersion = "1.0",
                    rulesetVersion = "none",
                    checksRun = emptyList(),
                    checksNotRun = emptyList(),
                    limitsHit = emptyList(),
                    findings = emptyList()
                )
            ),
            events = emptyList(),
            selectedFilter = ActivityFilter.ALL,
            selectedDateIso = todayIso,
            zoneId = zone
        )
        assertEquals(1, timeline.size)
        assertEquals("fa-today", (timeline.first() as ActivityTimelineItem.FileCheck).record.id)
    }

    // =========================================================================
    // V4 — OperationWaterfallCalculator & Diagnostics UI
    // =========================================================================

    @Test
    fun v4_waterfallDistinguishesUntimedFromZeroMsAndDetectsOverlap() {
        val base = 1_700_000_000_000L
        val run = OperationRun(
            id = "op-1",
            traceId = "trace-1",
            operationType = OperationType.FILE_ANALYSIS,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            status = OperationStatus.PARTIAL,
            startedAtUtcMs = base,
            finishedAtUtcMs = base + 100L,
            durationMs = 100L,
            summaryCode = "FS_PARTIAL",
            summaryText = "Partial",
            checksRunCount = 3,
            checksSkippedCount = 1,
            findingsCount = 0,
            limitsHitCount = 0,
            loggingCompleteness = LoggingCompleteness.COMPLETE,
            appVersion = "1.0.0",
            engineVersion = "1.0",
            rulesetVersion = null,
            environment = "test"
        )
        val steps = listOf(
            OperationStep("s1", "op-1", 1, "MAGIC", "Magic bytes", StepStatus.SUCCESS, base, base, 0L),
            OperationStep("s2", "op-1", 2, "HASH", "Streaming hash", StepStatus.SUCCESS, base + 10L, base + 70L, 60L),
            OperationStep("s3", "op-1", 3, "STRINGS", "Strings scan", StepStatus.SUCCESS, base + 30L, base + 90L, 60L),
            OperationStep("s4", "op-1", 4, "DEEP_APK", "Deep APK", StepStatus.SKIPPED, base + 90L, null, null, skipReasonCode = "NOT_APK")
        )

        val model = OperationWaterfallCalculator.buildWaterfall(run, steps)
        assertTrue(model.hasAnyTimedStage)
        assertTrue(model.overlapsDetected)
        assertEquals(100L, model.totalSpanMs)
        assertEquals(4, model.stages.size)

        val zeroBar = model.stages[0]
        assertTrue(zeroBar.isTimed)
        assertEquals("0 ms", zeroBar.durationLabel)

        val untimedBar = model.stages[3]
        assertFalse(untimedBar.isTimed)
        assertEquals("Not timed", untimedBar.durationLabel)
        assertEquals("NOT_APK", untimedBar.detailHint)
    }

    @Test
    fun v4_slowestStagesGroupsByOperationTypeAndEnforcesMinimumSamples() {
        fun makeDetail(id: String, type: OperationType, hashDur: Long, skipped: Boolean = false): OperationDetail {
            val run = OperationRun(
                id = id,
                traceId = "t-$id",
                operationType = type,
                sourceModule = SourceModule.FILE,
                trigger = OperationTrigger.USER_ACTION,
                status = OperationStatus.SUCCESS,
                startedAtUtcMs = 1000L,
                finishedAtUtcMs = 1000L + hashDur,
                durationMs = hashDur,
                summaryCode = "OK",
                summaryText = "OK",
                checksRunCount = 1,
                checksSkippedCount = 0,
                findingsCount = 0,
                limitsHitCount = 0,
                loggingCompleteness = LoggingCompleteness.COMPLETE,
                appVersion = "1.0",
                engineVersion = "1.0",
                rulesetVersion = null,
                environment = "test"
            )
            val step = OperationStep(
                id = "step-$id",
                operationId = id,
                sequenceNo = 1,
                stageCode = "HASH",
                stageLabel = "Streaming hash",
                status = if (skipped) StepStatus.SKIPPED else StepStatus.SUCCESS,
                startedAtUtcMs = 1000L,
                finishedAtUtcMs = 1000L + hashDur,
                durationMs = hashDur
            )
            return OperationDetail(run = run, steps = listOf(step), relatedLogs = emptyList())
        }

        // Only 2 FILE_ANALYSIS samples -> below threshold of 3
        val tooFew = OperationWaterfallCalculator.computeSlowestStages(
            operations = listOf(
                makeDetail("1", OperationType.FILE_ANALYSIS, 20),
                makeDetail("2", OperationType.FILE_ANALYSIS, 40),
                makeDetail("3", OperationType.FILE_ANALYSIS, 999, skipped = true),
                makeDetail("4", OperationType.SELF_TEST, 50)
            )
        )
        assertFalse(tooFew.hasEnoughSamples)

        // 4 FILE_ANALYSIS samples + 2 SELF_TEST samples -> only FILE_ANALYSIS qualifies
        val enough = OperationWaterfallCalculator.computeSlowestStages(
            operations = listOf(
                makeDetail("1", OperationType.FILE_ANALYSIS, 10),
                makeDetail("2", OperationType.FILE_ANALYSIS, 20),
                makeDetail("3", OperationType.FILE_ANALYSIS, 30),
                makeDetail("4", OperationType.FILE_ANALYSIS, 100),
                makeDetail("5", OperationType.SELF_TEST, 500),
                makeDetail("6", OperationType.SELF_TEST, 600)
            )
        )
        assertTrue(enough.hasEnoughSamples)
        assertEquals(1, enough.stats.size)
        val stat = enough.stats.first()
        assertEquals(OperationType.FILE_ANALYSIS, stat.operationType)
        assertEquals(4, stat.sampleCount)
        assertEquals(20L, stat.medianMs)
        assertEquals(100L, stat.p95Ms)
    }

    @Test
    fun v4_operationDetailScreenExpandsWaterfallChart() {
        val base = 1_700_000_000_000L
        val detail = OperationDetail(
            run = OperationRun(
                id = "op-ui-1",
                traceId = "trace-ui-1",
                operationType = OperationType.FILE_ANALYSIS,
                sourceModule = SourceModule.FILE,
                trigger = OperationTrigger.USER_ACTION,
                status = OperationStatus.SUCCESS,
                startedAtUtcMs = base,
                finishedAtUtcMs = base + 80L,
                durationMs = 80L,
                summaryCode = "FS_OK",
                summaryText = "Completed",
                checksRunCount = 2,
                checksSkippedCount = 0,
                findingsCount = 0,
                limitsHitCount = 0,
                loggingCompleteness = LoggingCompleteness.COMPLETE,
                appVersion = "1.0.0",
                engineVersion = "1.0",
                rulesetVersion = null,
                environment = "test"
            ),
            steps = listOf(
                OperationStep("s1", "op-ui-1", 1, "HASH", "Streaming hash", StepStatus.SUCCESS, base, base + 50L, 50L),
                OperationStep("s2", "op-ui-1", 2, "ENTROPY", "Entropy", StepStatus.SUCCESS, base + 50L, base + 80L, 30L)
            ),
            relatedLogs = emptyList()
        )

        val vm = buildMinimalDiagnosticsViewModel(detail)
        composeRule.setContent {
            SentinelTheme {
                OperationDetailScreen(
                    operationId = "op-ui-1",
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        composeRule.waitForIdle()
        composeRule.onNodeWithTag("operation_detail_list")
            .performScrollToNode(hasTestTag("op_waterfall_toggle"))
        composeRule.onNodeWithTag("op_waterfall_toggle").assertIsDisplayed().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("operation_detail_list")
            .performScrollToNode(hasTestTag("op_waterfall_chart"))
        composeRule.onNodeWithTag("op_waterfall_chart").assertIsDisplayed()
        composeRule.onNodeWithTag("op_waterfall_row_1").assertIsDisplayed()
    }

    // =========================================================================
    // V5 — UrlExplainabilityBuilder & PhishLensScreen
    // =========================================================================

    private fun testFinding(
        id: String,
        code: String,
        title: String,
        severity: Severity,
        confidence: Confidence,
        evidenceClass: EvidenceClass,
        explanation: String,
        category: FindingCategory = FindingCategory.IDENTITY
    ) = Finding(
        id = id,
        code = code,
        catalogVersion = 2,
        module = SourceModule.URL,
        subjectKind = "URL_SCAN",
        subjectId = "scan-1",
        category = category,
        evidenceClass = evidenceClass,
        title = title,
        explanation = explanation,
        severity = severity,
        confidence = confidence,
        params = emptyMap(),
        evidence = emptyList(),
        ruleId = code,
        engineVersion = "1.0.0",
        createdAtUtcMs = 1_700_000_000_000L
    )

    @Test
    fun v5_explainabilityMapsProvenanceAndDistinguishesPolicyBlockFromMalware() {
        val findings = listOf(
            testFinding(
                id = "f-1",
                code = "PL-REP-001",
                title = "Blocklist hit",
                severity = Severity.CRITICAL,
                confidence = Confidence.HIGH,
                evidenceClass = EvidenceClass.REPUTATION_MATCH,
                explanation = "Host is on your local blocklist.",
                category = FindingCategory.INTEL
            ),
            testFinding(
                id = "f-2",
                code = "PL-URL-003",
                title = "Mixed script",
                severity = Severity.HIGH,
                confidence = Confidence.HIGH,
                evidenceClass = EvidenceClass.HEURISTIC,
                explanation = "Domain mixes Cyrillic and Latin characters."
            ),
            testFinding(
                id = "f-3",
                code = "PL-ACT-001",
                title = "Cross-domain redirect",
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                evidenceClass = EvidenceClass.OBSERVATION,
                explanation = "Redirected to another domain.",
                category = FindingCategory.NETWORK
            ),
            testFinding(
                id = "f-4",
                code = "PL-URL-009",
                title = "Long URL",
                severity = Severity.LOW,
                confidence = Confidence.LOW,
                evidenceClass = EvidenceClass.HEURISTIC,
                explanation = "Unusually long URL.",
                category = FindingCategory.STRUCTURE
            ),
            testFinding(
                id = "f-policy",
                code = "PL-ACT-POLICY",
                title = "Blocked private IP",
                severity = Severity.INFO,
                confidence = Confidence.HIGH,
                evidenceClass = EvidenceClass.POLICY_BLOCK,
                explanation = "Private network range 192.168.0.0/16 is blocked.",
                category = FindingCategory.NETWORK
            )
        )

        val scan = UrlScanRecord(
            id = "scan-1",
            scannedAtUtcMs = 1_700_000_000_000L,
            source = UrlScanSource.MANUAL_INPUT,
            rawUrlRedacted = "https://xn--pple-43d.example/login",
            normalizedUrl = "https://xn--pple-43d.example/login",
            scheme = "https",
            host = "xn--pple-43d.example",
            asciiHost = "xn--pple-43d.example",
            displayHost = "аpple.example",
            verdict = Verdict.KNOWN_MALICIOUS,
            findings = findings,
            checksRun = listOf("Static URL inspection"),
            checksNotRun = listOf("External threat intelligence lookup (offline mode)"),
            safeFetchSummary = SafeFetchSummary(
                attempted = true,
                blockedByPolicy = true,
                blockReason = "Private IP address 192.168.1.1 is blocked by SafeFetcher policy"
            ),
            isIdn = true,
            isShortener = false,
            isIpLiteral = false
        )

        val summary = UrlExplainabilityBuilder.build(scan)
        assertEquals("Why this link got this result", summary.title)
        assertEquals(3, summary.reasons.size)
        assertEquals(SignalProvenance.LOCAL_INTEL, summary.reasons[0].provenance)
        assertEquals(SignalProvenance.LOCAL_CHECK, summary.reasons[1].provenance)
        assertEquals(SignalProvenance.SAFE_FETCH, summary.reasons[2].provenance)
        assertNotNull(summary.policyBlockNotice)
        assertTrue(summary.policyBlockNotice!!.contains("not a malicious-site verdict", ignoreCase = true))
        assertEquals(1, summary.checksNotPerformed.size)
    }

    @Test
    fun v5_explainabilityZeroFindingsNeverClaimsSafe() {
        val cleanScan = UrlScanRecord(
            id = "scan-clean",
            scannedAtUtcMs = 1_700_000_000_000L,
            source = UrlScanSource.MANUAL_INPUT,
            rawUrlRedacted = "https://example.org/",
            normalizedUrl = "https://example.org/",
            scheme = "https",
            host = "example.org",
            asciiHost = "example.org",
            displayHost = "example.org",
            verdict = Verdict.NOT_FLAGGED,
            findings = emptyList(),
            checksRun = listOf("Static URL inspection"),
            checksNotRun = listOf("Live destination inspection (opt-in not requested)"),
            safeFetchSummary = null,
            isIdn = false,
            isShortener = false,
            isIpLiteral = false
        )

        val summary = UrlExplainabilityBuilder.build(cleanScan)
        assertTrue(summary.hasZeroSecurityFindings)
        assertTrue(summary.reasons.isEmpty())
        assertNull(summary.policyBlockNotice)
        assertTrue(summary.summaryStatement.contains("does not guarantee", ignoreCase = true))
        assertEquals(1, summary.checksNotPerformed.size)
    }

    @Test
    fun v5_phishLensScreenRendersExplainabilityCardAndPolicyNotice() {
        val urlRepo = RoomUrlScanRepository(db)
        val dispatchers = DefaultDispatcherProvider()
        val safeFetcher = object : LinkSafeFetcher {
            override suspend fun inspectDestination(url: String): SafeFetchSummary = SafeFetchSummary(
                attempted = true,
                blockedByPolicy = true,
                blockReason = "Private IP 192.168.1.1 blocked by policy"
            )
        }
        val analyzeUrlUseCase = AnalyzeUrlUseCase(
            urlScanRepository = urlRepo,
            reputationProviders = emptyList(),
            safeFetcher = safeFetcher,
            clock = fixedClock(1_700_000_000_000L),
            dispatchers = dispatchers
        )
        val scanResult = runBlocking {
            analyzeUrlUseCase("http://192.168.1.1/login", UrlScanSource.MANUAL_INPUT, allowSafeFetch = true)
        }
        assertTrue(scanResult is Outcome.Success)
        val scan = (scanResult as Outcome.Success).value

        val vm = PhishLensViewModel(
            analyzeUrl = analyzeUrlUseCase,
            observeUrlScans = ObserveUrlScansUseCase(urlRepo),
            deleteUrlScan = DeleteUrlScanUseCase(urlRepo, dispatchers)
        )
        vm.selectScan(scan)

        composeRule.setContent {
            SentinelTheme {
                PhishLensScreen(viewModel = vm)
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("phishlens_screen")
            .performScrollToNode(hasTestTag("phishlens_explainability_card"))
        composeRule.onNodeWithTag("phishlens_explainability_card").assertIsDisplayed()
        composeRule.onNodeWithTag("phishlens_policy_block_notice").assertIsDisplayed()
        composeRule.onAllNodesWithText("Local check", substring = true)[0].assertIsDisplayed()
    }

    private fun buildMinimalDiagnosticsViewModel(detail: OperationDetail): DiagnosticsViewModel {
        val dispatchers = DefaultDispatcherProvider()
        val clock = fixedClock(1_700_000_000_000L)
        val fakeDiagRepo = object : DiagnosticsRepository, OperationRecorder by NoOpOperationRecorder {
            override fun observeOperations(filter: OperationFilter): Flow<List<OperationRun>> = flowOf(listOf(detail.run))
            override fun observeOperationDetail(operationId: String): Flow<OperationDetail?> =
                flowOf(if (operationId == detail.run.id) detail else null)
            override fun observeDiagnosticLogs(filter: DiagnosticLogFilter): Flow<List<DiagnosticLogEntry>> = flowOf(emptyList())
            override fun observeRecentErrorCount(sinceUtcMs: Long): Flow<Int> = flowOf(0)
            override fun observeTotalOperationCount(): Flow<Int> = flowOf(1)
            override fun observeLastSuccessfulOperation(operationType: OperationType): Flow<OperationRun?> = flowOf(null)
            override fun observeLastFailedOrInterruptedOperation(): Flow<OperationRun?> = flowOf(null)
            override suspend fun getOperationsSince(sinceUtcMs: Long?, limit: Int): List<OperationDetail> = listOf(detail)
            override suspend fun getLogsSince(sinceUtcMs: Long?, includeDebug: Boolean, limit: Int): List<DiagnosticLogEntry> = emptyList()
            override suspend fun recoverInterruptedOperations(): Int = 0
            override suspend fun runRoomSelfTestProbe(): Boolean = true
            override suspend fun getStorageSummary(): StorageDiagnosticsSummary = StorageDiagnosticsSummary(
                databaseOpen = true,
                schemaVersion = 5,
                databaseBytes = 4096L,
                quarantineDirWritable = true,
                quarantineFileCount = 0,
                quarantineBytes = 0L,
                operationRunCount = 1,
                operationStepCount = detail.steps.size,
                diagnosticLogCount = 0,
                auditLogCount = 0
            )
            override suspend fun pruneExpiredRecords(
                dryRun: Boolean,
                operationRetentionDays: Int,
                infoLogRetentionDays: Int,
                warnErrorLogRetentionDays: Int,
                auditLogRetentionDays: Int,
                maxOperationRuns: Int,
                maxDiagnosticLogs: Int
            ): RetentionCleanupResult = RetentionCleanupResult(
                ranAtUtcMs = 1_700_000_000_000L,
                operationRunsPruned = 0,
                diagnosticLogsPruned = 0,
                auditLogsPruned = 0,
                expiredQuarantineFilesDeleted = 0,
                failedDeletions = 0,
                pinnedItemsPreserved = 0
            )
        }
        val fakeAuditRepo = object : AuditLogRepository {
            override fun observeRecentAuditRecords(limit: Int): Flow<List<AuditLogRecord>> = flowOf(emptyList())
            override suspend fun append(actor: String, action: String, targetKind: String?, targetId: String?, details: Map<String, Any?>): AuditLogRecord =
                AuditLogRecord(1, 0L, actor, action, targetKind, targetId, "{}", "GENESIS", "abc")
            override suspend fun verifyChain(): AuditChainVerification = AuditChainVerification(
                status = AuditChainStatus.EMPTY,
                checkedCount = 0,
                verifiedAtUtcMs = 1_700_000_000_000L,
                detail = "Empty"
            )
        }
        val fakeSettings = object : SettingsRepository {
            override val settings: Flow<AppSettings> = MutableStateFlow(AppSettings())
            override suspend fun setImportCapMiB(capMiB: Int) {}
            override suspend fun setQuarantineRetentionDays(days: Int) {}
            override suspend fun setThemePreference(preference: ThemePreference) {}
            override suspend fun setDebugLoggingEnabled(enabled: Boolean) {}
            override suspend fun resetToDefaults() {}
        }
        val fakeCaps = object : CapabilityInspector {
            override fun inspectCurrentCapabilities(): List<CapabilityStatus> = emptyList()
        }
        val fakeBridge = object : DiagnosticsPlatformBridge {
            override val appVersion: String = "1.0.0"
            override val environmentLabel: String = "test"
            override val androidVersion: String = "15"
            override val apiLevel: Int = 35
            override val deviceManufacturerModel: String = "Test Device"
            override fun inspectQuarantineDirectory(): QuarantineDirStatus = QuarantineDirStatus(true, true, 0, 0L)
            override suspend fun runQuarantineIoSelfTest(): Pair<Boolean, String> = true to "OK"
            override suspend fun runDataStoreSelfTest(): Pair<Boolean, String> = true to "OK"
            override fun getDatabaseFileSizeBytes(): Long = 4096L
            override suspend fun writeExportFileForShare(fileName: String, content: String): String? = null
        }
        val fileRepo = RoomFileAnalysisRepository(db, stubSampleStore)
        return DiagnosticsViewModel(
            diagnosticsRepository = fakeDiagRepo,
            auditLogRepository = fakeAuditRepo,
            settingsRepository = fakeSettings,
            capabilityInspector = fakeCaps,
            platformBridge = fakeBridge,
            runSelfTestUseCase = RunSelfTestUseCase(fakeDiagRepo, fakeAuditRepo, fakeCaps, fakeBridge, clock, dispatchers),
            buildDiagnosticExportUseCase = BuildDiagnosticExportUseCase(fakeDiagRepo, fakeAuditRepo, fakeCaps, fakeSettings, fileRepo, fakeBridge, clock, dispatchers),
            runRetentionCleanupUseCase = RunRetentionCleanupUseCase(fakeDiagRepo, fakeAuditRepo, dispatchers),
            verifyAuditChainUseCase = VerifyAuditChainUseCase(fakeAuditRepo, fakeDiagRepo, dispatchers),
            clock = clock
        )
    }
}
