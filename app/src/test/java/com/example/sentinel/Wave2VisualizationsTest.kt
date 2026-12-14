package com.example.sentinel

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
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.repository.RoomDeviceAuditRepository
import com.example.sentinel.domain.platform.DevicePackageInspector
import com.example.sentinel.domain.usecase.FileWorkbenchSnapshot
import com.example.sentinel.domain.usecase.ObserveDeviceAuditHistoryUseCase
import com.example.sentinel.domain.usecase.ObserveLatestDeviceAuditUseCase
import com.example.sentinel.domain.usecase.RunDeviceAuditUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.device.AppPermissionSnapshot
import com.example.sentinel.engine.device.AppSnapshot
import com.example.sentinel.engine.device.AppSpecialAccessSnapshot
import com.example.sentinel.engine.device.DeviceAuditComparisonCalculator
import com.example.sentinel.engine.device.DeviceAuditComparisonStatus
import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.device.PermissionCategory
import com.example.sentinel.engine.device.PermissionChangeDirection
import com.example.sentinel.engine.device.SpecialAccessState
import com.example.sentinel.engine.device.SpecialAccessType
import com.example.sentinel.engine.file.ByteClassProfile
import com.example.sentinel.engine.file.EntropyAnalysisResult
import com.example.sentinel.engine.file.ExtractedString
import com.example.sentinel.engine.file.HexPage
import com.example.sentinel.engine.file.IocExtractionResult
import com.example.sentinel.engine.file.StringDensityCalculator
import com.example.sentinel.engine.file.StringEncoding
import com.example.sentinel.engine.file.StringQuality
import com.example.sentinel.engine.file.StringsExtractionResult
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.feature.deviceaudit.DeviceAuditScreen
import com.example.sentinel.feature.deviceaudit.DeviceAuditViewModel
import com.example.sentinel.feature.filesleuth.FileWorkbenchSection
import com.example.sentinel.feature.filesleuth.FileWorkbenchUiState
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
class Wave2VisualizationsTest {

    @get:Rule
    val composeRule = createComposeRule()

    private lateinit var db: SentinelDatabase

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .setQueryExecutor { it.run() }
            .setTransactionExecutor { it.run() }
            .build()
    }

    @After
    fun tearDown() {
        db.close()
    }

    // -------------------------------------------------------------------------
    // V2 — DeviceAuditComparisonCalculator unit tests
    // -------------------------------------------------------------------------

    @Test
    fun v2_noPreviousAudit_returnsHonestNoPreviousState() {
        val current = sampleAudit(id = "a1", completedAtUtcMs = 2_000L, completeness = InventoryCompleteness.FULL)
        val summary = DeviceAuditComparisonCalculator.compare(current = current, previous = null)
        assertEquals(DeviceAuditComparisonStatus.NO_PREVIOUS_AUDIT, summary.status)
        assertFalse(summary.hasAnyChanges)
        assertNotNull(summary.honestyNotice)
    }

    @Test
    fun v2_unavailableCompleteness_blocksMisleadingZeroDiff() {
        val prev = sampleAudit(id = "a1", completedAtUtcMs = 1_000L, completeness = InventoryCompleteness.UNAVAILABLE)
        val curr = sampleAudit(id = "a2", completedAtUtcMs = 2_000L, completeness = InventoryCompleteness.FULL)
        val summary = DeviceAuditComparisonCalculator.compare(current = curr, previous = prev)
        assertEquals(DeviceAuditComparisonStatus.NOT_COMPARABLE_UNAVAILABLE, summary.status)
        assertTrue(summary.honestyNotice.orEmpty().contains("No comparable previous audit", ignoreCase = true))
    }

    @Test
    fun v2_partialVisibility_flagsPartialAndExcludesUnobservablePermissionTransitions() {
        val appCommonPrev = sampleApp(
            pkg = "com.example.chat",
            name = "Chat",
            permissions = listOf(
                AppPermissionSnapshot("android.permission.CAMERA", PermissionCategory.CAMERA, true, false, true),
                AppPermissionSnapshot("android.permission.RECORD_AUDIO", PermissionCategory.MICROPHONE, true, true, true),
                // Unobservable in prev, granted in curr -> MUST NOT count as newly granted
                AppPermissionSnapshot("android.permission.READ_CONTACTS", PermissionCategory.CONTACTS, true, null, true)
            ),
            specialAccess = listOf(
                AppSpecialAccessSnapshot(SpecialAccessType.ACCESSIBILITY_SERVICE, SpecialAccessState.NOT_GRANTED, ""),
                AppSpecialAccessSnapshot(SpecialAccessType.DISPLAY_OVER_APPS, SpecialAccessState.UNOBSERVABLE, "")
            )
        )
        val appCommonCurr = sampleApp(
            pkg = "com.example.chat",
            name = "Chat",
            permissions = listOf(
                AppPermissionSnapshot("android.permission.CAMERA", PermissionCategory.CAMERA, true, true, true),
                AppPermissionSnapshot("android.permission.RECORD_AUDIO", PermissionCategory.MICROPHONE, true, false, true),
                AppPermissionSnapshot("android.permission.READ_CONTACTS", PermissionCategory.CONTACTS, true, true, true)
            ),
            specialAccess = listOf(
                AppSpecialAccessSnapshot(SpecialAccessType.ACCESSIBILITY_SERVICE, SpecialAccessState.GRANTED, "active"),
                AppSpecialAccessSnapshot(SpecialAccessType.DISPLAY_OVER_APPS, SpecialAccessState.GRANTED, "active")
            )
        )

        val prev = sampleAudit(
            id = "a1",
            completedAtUtcMs = 1_000L,
            completeness = InventoryCompleteness.PARTIAL,
            apps = listOf(appCommonPrev, sampleApp("com.example.old", "OldApp")),
            findings = listOf(sampleFinding("f1", "DEV_OLD", "Old issue", "com.example.old"))
        )
        val curr = sampleAudit(
            id = "a2",
            completedAtUtcMs = 2_000L,
            completeness = InventoryCompleteness.FULL,
            apps = listOf(appCommonCurr, sampleApp("com.example.newapp", "NewApp")),
            findings = listOf(sampleFinding("f2", "DEV_NEW", "New issue", "com.example.newapp"))
        )

        val summary = DeviceAuditComparisonCalculator.compare(current = curr, previous = prev)
        assertEquals(DeviceAuditComparisonStatus.COMPARABLE, summary.status)
        assertTrue(summary.isPartialVisibility)
        assertTrue(summary.honestyNotice.orEmpty().contains("partial app list", ignoreCase = true))

        assertEquals(listOf("com.example.newapp"), summary.newlyVisibleApps.map { it.packageName })
        assertEquals(listOf("com.example.old"), summary.noLongerVisibleApps.map { it.packageName })

        // CAMERA false->true, RECORD_AUDIO true->false; READ_CONTACTS null->true excluded into unobservableTransitionsCount
        assertEquals(1, summary.newlyGrantedPermissions.size)
        assertEquals("android.permission.CAMERA", summary.newlyGrantedPermissions.first().permissionName)
        assertEquals(PermissionChangeDirection.NEWLY_GRANTED, summary.newlyGrantedPermissions.first().direction)

        assertEquals(1, summary.noLongerGrantedPermissions.size)
        assertEquals("android.permission.RECORD_AUDIO", summary.noLongerGrantedPermissions.first().permissionName)

        // ACCESSIBILITY_SERVICE NOT_GRANTED->GRANTED counted; DISPLAY_OVER_APPS UNOBSERVABLE->GRANTED counted as unobservable transition
        assertEquals(1, summary.specialAccessChanges.size)
        assertEquals(SpecialAccessType.ACCESSIBILITY_SERVICE, summary.specialAccessChanges.first().type)
        assertEquals(2, summary.unobservableTransitionsCount)

        assertEquals(1, summary.newFindings.size)
        assertEquals("DEV_NEW", summary.newFindings.first().code)
        assertEquals(1, summary.resolvedFindings.size)
        assertEquals("DEV_OLD", summary.resolvedFindings.first().code)
    }

    // -------------------------------------------------------------------------
    // V3 — StringDensityCalculator unit tests
    // -------------------------------------------------------------------------

    @Test
    fun v3_densityCalculator_reconcilesCountsRejectsOutOfRangeAndAlignsHex() {
        val strings = listOf(
            ExtractedString("hello_start", offset = 5L, encoding = StringEncoding.ASCII, byteLength = 11, quality = StringQuality.HIGH_CONFIDENCE),
            ExtractedString("mid_alpha", offset = 515L, encoding = StringEncoding.ASCII, byteLength = 9, quality = StringQuality.HIGH_CONFIDENCE),
            ExtractedString("raw_noise", offset = 520L, encoding = StringEncoding.ASCII, byteLength = 9, quality = StringQuality.LOW_CONFIDENCE),
            ExtractedString("end_tail", offset = 1023L, encoding = StringEncoding.UTF_8, byteLength = 8, quality = StringQuality.HIGH_CONFIDENCE),
            ExtractedString("bad_negative", offset = -4L, encoding = StringEncoding.ASCII, byteLength = 12, quality = StringQuality.HIGH_CONFIDENCE),
            ExtractedString("bad_beyond", offset = 2048L, encoding = StringEncoding.ASCII, byteLength = 10, quality = StringQuality.HIGH_CONFIDENCE)
        )
        val extraction = StringsExtractionResult(
            strings = strings,
            bytesScanned = 1024L,
            totalFileBytes = 4096L,
            truncated = true,
            minLength = 4,
            truncatedByStringCap = false,
            truncatedByByteCap = true,
            highConfidenceCount = 5,
            lowConfidenceCount = 1
        )

        val highOnly = StringDensityCalculator.calculate(extraction, includeLowConfidence = false, bucketCount = 32)
        assertEquals(32, highOnly.buckets.size)
        assertEquals(3, highOnly.includedStringCount)
        assertEquals(2, highOnly.discardedOutOfRangeCount)
        assertEquals(highOnly.includedStringCount, highOnly.buckets.sumOf { it.stringCount })
        assertTrue(highOnly.truncatedByByteCap)
        assertFalse(highOnly.truncatedByStringCap)
        assertTrue(highOnly.buckets.all { it.alignedHexOffset % 16L == 0L })

        val withRaw = StringDensityCalculator.calculate(extraction, includeLowConfidence = true, bucketCount = 32)
        assertEquals(4, withRaw.includedStringCount)
        assertEquals(4, withRaw.buckets.sumOf { it.stringCount })
    }

    @Test
    fun v3_densityCalculator_handlesEmptyAndTinyFilesSafely() {
        val empty = StringsExtractionResult(
            strings = emptyList(),
            bytesScanned = 0L,
            totalFileBytes = 0L,
            truncated = false,
            minLength = 4
        )
        val emptyProfile = StringDensityCalculator.calculate(empty, includeLowConfidence = false)
        assertTrue(emptyProfile.buckets.isEmpty())
        assertEquals(0, emptyProfile.includedStringCount)

        val tiny = StringsExtractionResult(
            strings = listOf(
                ExtractedString("abcd", offset = 0L, encoding = StringEncoding.ASCII, byteLength = 4, quality = StringQuality.HIGH_CONFIDENCE)
            ),
            bytesScanned = 8L,
            totalFileBytes = 8L,
            truncated = false,
            minLength = 4
        )
        val tinyProfile = StringDensityCalculator.calculate(tiny, includeLowConfidence = false, bucketCount = 32)
        assertEquals(8, tinyProfile.bucketCount)
        assertEquals(1, tinyProfile.buckets.sumOf { it.stringCount })
    }

    // -------------------------------------------------------------------------
    // V2 — Compose UI test for DeviceAuditComparisonCard
    // -------------------------------------------------------------------------

    @Test
    fun v2_deviceAuditScreen_rendersComparisonAndNavigatesOnAppTap() {
        val repo = RoomDeviceAuditRepository(db)
        val clock = object : SentinelClock {
            override fun nowUtcMs(): Long = 20_000L
            override fun monotonicNanos(): Long = 100L
        }
        val dispatchers = object : DispatcherProvider {
            override val io: CoroutineDispatcher = Dispatchers.Unconfined
            override val default: CoroutineDispatcher = Dispatchers.Unconfined
            override val main: CoroutineDispatcher = Dispatchers.Main
        }
        val prev = sampleAudit(
            id = "audit_prev",
            completedAtUtcMs = 10_000L,
            completeness = InventoryCompleteness.PARTIAL,
            apps = listOf(sampleApp("com.example.base", "BaseApp"))
        )
        val curr = sampleAudit(
            id = "audit_curr",
            completedAtUtcMs = 20_000L,
            completeness = InventoryCompleteness.FULL,
            apps = listOf(
                sampleApp("com.example.base", "BaseApp"),
                sampleApp("com.example.added", "AddedApp")
            )
        )
        runBlocking {
            repo.saveAuditBundle(prev, sampleEvent("ev_prev", prev.id, 10_000L))
            repo.saveAuditBundle(curr, sampleEvent("ev_curr", curr.id, 20_000L))
        }

        val vm = DeviceAuditViewModel(
            runDeviceAudit = RunDeviceAuditUseCase(
                inspector = object : DevicePackageInspector {
                    override suspend fun inspectDevice() = throw UnsupportedOperationException()
                },
                repository = repo,
                clock = clock,
                dispatchers = dispatchers
            ),
            observeLatestAudit = ObserveLatestDeviceAuditUseCase(repo),
            observeAuditHistory = ObserveDeviceAuditHistoryUseCase(repo),
            repository = repo
        )

        var openedPkg: String? = null
        composeRule.setContent {
            SentinelTheme {
                DeviceAuditScreen(
                    viewModel = vm,
                    onOpenAppDetail = { _, pkg -> openedPkg = pkg }
                )
            }
        }

        composeRule.waitUntil(timeoutMillis = 5_000) {
            vm.uiState.value.comparison != null
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("device_audit_screen")
            .performScrollToNode(hasTestTag("device_audit_comparison_card"))
        composeRule.onNodeWithTag("device_audit_comparison_card").assertIsDisplayed()
        composeRule.onNodeWithText("Since your last check").assertIsDisplayed()
        composeRule.onNodeWithText("Newly visible apps").assertIsDisplayed()

        composeRule.onNodeWithTag("device_comparison_details_toggle").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("device_audit_screen")
            .performScrollToNode(hasTestTag("comparison_app_com.example.added"))
        composeRule.onNodeWithTag("comparison_app_com.example.added").performClick()
        composeRule.waitForIdle()
        assertEquals("com.example.added", openedPkg)
    }

    // -------------------------------------------------------------------------
    // V3 — Compose UI test for FileWorkbenchSection StringDensityStripChart
    // -------------------------------------------------------------------------

    @Test
    fun v3_fileWorkbench_filtersByBucketAndJumpsToAlignedHexOffset() {
        val strings = listOf(
            ExtractedString("alpha_header_string", offset = 16L, encoding = StringEncoding.ASCII, byteLength = 19, quality = StringQuality.HIGH_CONFIDENCE),
            ExtractedString("omega_footer_string", offset = 980L, encoding = StringEncoding.ASCII, byteLength = 19, quality = StringQuality.HIGH_CONFIDENCE)
        )
        val snapshot = FileWorkbenchSnapshot(
            analysisId = "ana_1",
            stringsResult = StringsExtractionResult(
                strings = strings,
                bytesScanned = 1024L,
                totalFileBytes = 1024L,
                truncated = false,
                minLength = 4,
                highConfidenceCount = 2,
                lowConfidenceCount = 0
            ),
            entropyResult = EntropyAnalysisResult(
                overallEntropyBits = 4.2,
                blocks = emptyList(),
                isCompressedFormatExempt = false,
                bytesScanned = 1024L,
                totalFileBytes = 1024L,
                truncated = false,
                summaryLabel = "Typical text",
                plainExplanation = "Readable content.",
                byteClassProfile = ByteClassProfile(printableAsciiBytes = 900L, whitespaceBytes = 124L)
            ),
            hexPage = HexPage(offset = 0L, pageSize = 256, totalFileSizeBytes = 1024L, bytesRead = 256, lines = emptyList()),
            iocResult = IocExtractionResult(iocs = emptyList(), scannedStringCount = 2)
        )

        var jumpedHexOffset: Long? = null
        composeRule.setContent {
            SentinelTheme {
                FileWorkbenchSection(
                    hasQuarantineFile = true,
                    workbenchState = FileWorkbenchUiState(snapshot = snapshot),
                    onLoadWorkbench = {},
                    onChangeHexOffset = { jumpedHexOffset = it },
                    onCopyText = { _, _ -> }
                )
            }
        }

        // Open the expandable workbench section
        composeRule.onNodeWithTag("file_workbench_toggle").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("strings_density_strip").assertIsDisplayed()
        composeRule.onNodeWithText("Where readable strings occur").assertIsDisplayed()

        // Tap bucket 30 (contains offset 980 in 1024 B / 32 buckets -> bucket 30 = [960, 992))
        composeRule.onNodeWithTag("strings_density_bucket_30").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("strings_density_selected_range").assertIsDisplayed()
        composeRule.onNodeWithText("omega_footer_string").assertIsDisplayed()
        composeRule.onNodeWithText("alpha_header_string").assertDoesNotExist()

        // Jump to aligned Hex offset (960 is already 16-byte aligned -> 960L)
        composeRule.onNodeWithTag("strings_density_jump_hex_button").performClick()
        composeRule.waitForIdle()
        assertEquals(960L, jumpedHexOffset)
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private fun sampleAudit(
        id: String,
        completedAtUtcMs: Long,
        completeness: InventoryCompleteness,
        apps: List<AppSnapshot> = emptyList(),
        findings: List<Finding> = emptyList()
    ): DeviceAuditRecord = DeviceAuditRecord(
        id = id,
        startedAtUtcMs = completedAtUtcMs - 500L,
        completedAtUtcMs = completedAtUtcMs,
        completeness = completeness,
        completenessReason = "Test snapshot",
        androidVersion = "15",
        apiLevel = 35,
        securityPatch = "2026-10-01",
        screenLockSecure = true,
        biometricStatus = "Configured",
        postureChecks = emptyList(),
        apps = apps,
        findings = findings,
        diff = null
    )

    private fun sampleApp(
        pkg: String,
        name: String,
        permissions: List<AppPermissionSnapshot> = emptyList(),
        specialAccess: List<AppSpecialAccessSnapshot> = emptyList()
    ): AppSnapshot = AppSnapshot(
        packageName = pkg,
        appName = name,
        versionName = "1.0",
        versionCode = 1L,
        isSystemApp = false,
        targetSdk = 35,
        minSdk = 26,
        installedAtUtcMs = 1_000L,
        updatedAtUtcMs = 1_000L,
        installerPackage = "com.android.vending",
        signingCertSha256 = "abc123",
        isDebuggable = false,
        permissions = permissions,
        specialAccess = specialAccess
    )

    private fun sampleFinding(
        id: String,
        code: String,
        title: String,
        pkg: String
    ): Finding = Finding(
        id = id,
        code = code,
        catalogVersion = 1,
        module = SourceModule.DEVICE,
        subjectKind = "DEVICE_AUDIT",
        subjectId = "audit",
        category = FindingCategory.CAPABILITY,
        evidenceClass = EvidenceClass.OBSERVATION,
        title = title,
        explanation = "Test explanation",
        severity = Severity.MEDIUM,
        confidence = Confidence.HIGH,
        params = mapOf("package_name" to pkg),
        evidence = emptyList(),
        ruleId = code,
        engineVersion = "1.0",
        createdAtUtcMs = 1_000L
    )

    private fun sampleEvent(id: String, refId: String, ts: Long): SecurityEvent = SecurityEvent(
        id = id,
        type = "DEVICE_AUDIT_COMPLETED",
        sourceModule = SourceModule.DEVICE,
        occurredAtUtcMs = ts,
        lastOccurredAtUtcMs = ts,
        recordedAtUtcMs = ts,
        occurrenceCount = 1,
        severity = Severity.INFO,
        confidence = Confidence.HIGH,
        summary = "Device check completed",
        entityKind = "DEVICE_AUDIT",
        entityRef = refId,
        mode = EventMode.MANUAL,
        alertState = AlertState.NONE,
        dedupeKey = "device:$refId"
    )
}
