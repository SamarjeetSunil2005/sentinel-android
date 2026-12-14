package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.test.core.app.ApplicationProvider
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.core.designsystem.SentinelWidthClass
import com.example.sentinel.core.designsystem.calculateSentinelLayoutMetrics
import com.example.sentinel.core.navigation.SentinelAppShell
import com.example.sentinel.di.SentinelAppContainer
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.DashboardSummary
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.entity.WipeReport
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.CaseRepository
import com.example.sentinel.domain.repository.EventRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.MaintenanceRepository
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.DeleteFileSampleUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.WipeAllDataUseCase
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SystemSentinelClock
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.LayeredFileClassification
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.file.StructureValidationState
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.CaseSummary
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.feature.cases.CasesScreen
import com.example.sentinel.feature.cases.CasesViewModel
import com.example.sentinel.feature.dashboard.DashboardContent
import com.example.sentinel.feature.dashboard.HomeOverviewMode
import com.example.sentinel.feature.dashboard.resolveHomeOverviewMode
import com.example.sentinel.feature.filesleuth.AnalyzeScreen
import com.example.sentinel.feature.filesleuth.FileAnalysisDetailScreen
import com.example.sentinel.feature.filesleuth.FileSleuthViewModel
import com.example.sentinel.feature.netwatch.MonitorScreen
import com.example.sentinel.feature.settings.SettingsScreen
import com.example.sentinel.feature.settings.SettingsViewModel
import com.example.sentinel.platform.capability.AndroidCapabilityInspector
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.map
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class SentinelUiRedesignTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun primaryFiveTabNavigation_displaysFriendlyLabelsAndSwitchesScreens() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val container = SentinelAppContainer(context)

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                SentinelAppShell(container = container)
            }
        }

        // Wait for Room-backed DashboardSummary Flow to emit and display Home
        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("home_screen").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("home_screen").assertIsDisplayed()
        composeRule.onNodeWithText("SENTINEL").assertIsDisplayed()
        composeRule.onNodeWithText("Your phone's security, made clearer.").assertIsDisplayed()
        composeRule.onNodeWithText("Device security check is ready").assertIsDisplayed()
        composeRule.onNodeWithText("Works offline").assertIsDisplayed()
        composeRule.onNodeWithText("Device check unavailable").assertDoesNotExist()
        composeRule.onNodeWithText("RESTRICTED_GENERIC", substring = true).assertDoesNotExist()
        composeRule.onNodeWithText("PoC-0.3", substring = true).assertDoesNotExist()

        // Navigate across all 5 primary destinations
        composeRule.onNodeWithTag("nav_analyze").performClick()
        composeRule.onNodeWithTag("analyze_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Scan something").assertIsDisplayed()
        composeRule.onNodeWithText("Choose a file").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_monitor").performClick()
        composeRule.onNodeWithTag("monitor_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Explore the security checks available on your phone.").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_cases").performClick()
        composeRule.onNodeWithTag("cases_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Your recent file checks, alerts, and security history.").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_settings").performClick()
        composeRule.onNodeWithTag("settings_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Manage appearance, privacy, and local storage.").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_home").performClick()
        composeRule.onNodeWithTag("home_screen").assertIsDisplayed()

        container.database.close()
    }

    @Test
    fun homeDynamicStates_resolveAllRealCoverageAndAlertModesWithoutHardcoding() {
        val freshSummary = DashboardSummary(
            analyzedFileCount = 0,
            openAlertCount = 0,
            openCaseCount = 0,
            recentEvents = emptyList(),
            latestFileAnalysis = null,
            capabilities = emptyList()
        )
        assertEquals(HomeOverviewMode.FILE_CHECKING_READY, resolveHomeOverviewMode(freshSummary))

        val cleanCheckedSummary = freshSummary.copy(
            analyzedFileCount = 2,
            latestFileAnalysis = sampleAnalysisRecord("c1", "doc.pdf", Verdict.NOT_FLAGGED, "0".repeat(64), emptyList())
        )
        assertEquals(HomeOverviewMode.FILES_CHECKED_NO_WARNINGS, resolveHomeOverviewMode(cleanCheckedSummary))

        val attentionSummary = cleanCheckedSummary.copy(openAlertCount = 1)
        assertEquals(HomeOverviewMode.ATTENTION_NEEDED, resolveHomeOverviewMode(attentionSummary))

        val partialSummary = freshSummary.copy(
            analyzedFileCount = 1,
            latestFileAnalysis = sampleAnalysisRecord(
                id = "p1",
                fileName = "large.bin",
                verdict = Verdict.UNDETERMINED,
                sha256 = "0".repeat(64),
                findings = emptyList(),
                status = AnalysisStatus.PARTIAL_LIMIT_HIT
            )
        )
        assertEquals(HomeOverviewMode.PARTIAL_ANALYSIS, resolveHomeOverviewMode(partialSummary))

        val deviceAuditReadySummary = freshSummary.copy(
            capabilities = listOf(
                CapabilityStatus(
                    id = "device_security_audit",
                    title = "Device security",
                    module = SourceModule.DEVICE,
                    state = CapabilityState.AVAILABLE,
                    detail = "Active"
                )
            )
        )
        assertEquals(HomeOverviewMode.DEVICE_AUDIT_READY, resolveHomeOverviewMode(deviceAuditReadySummary))
    }

    @Test
    fun homeScreen_attentionStateDisplaysWarningCardAndUpcomingProtectionCompactly() {
        val flagged = sampleAnalysisRecord("a1", "invoice.pdf", Verdict.SUSPICIOUS, "a".repeat(64), emptyList())
        val summary = DashboardSummary(
            analyzedFileCount = 1,
            openAlertCount = 1,
            openCaseCount = 0,
            recentEvents = emptyList(),
            latestFileAnalysis = flagged,
            capabilities = emptyList(),
            recentFileAnalyses = listOf(flagged)
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                DashboardContent(
                    summary = summary,
                    onOpenAnalyze = {},
                    onOpenProtect = {},
                    onOpenActivity = {},
                    onOpenAnalysisDetail = {}
                )
            }
        }

        composeRule.onNodeWithText("Attention needed").assertIsDisplayed()
        composeRule.onNodeWithText("1 item to review").assertIsDisplayed()
        composeRule.onNodeWithTag("home_screen")
            .performScrollToNode(hasText("More ways to stay protected"))
        composeRule.onNodeWithText("More ways to stay protected").assertIsDisplayed()
        composeRule.onNodeWithTag("home_screen")
            .performScrollToNode(hasText("Network protection"))
        composeRule.onNodeWithText("Network protection").assertIsDisplayed()
    }

    @Test
    fun scanScreen_showsFriendlyEmptyStateAndCompactMoreChecksSection() {
        val fakeRepo = FakeFileAnalysisRepository()
        val fakeSettings = FakeSettingsRepository()
        val vm = buildFileSleuthViewModel(fakeRepo, fakeSettings)

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                AnalyzeScreen(
                    viewModel = vm,
                    onOpenAnalysisDetail = {}
                )
            }
        }

        composeRule.onNodeWithText("Scan something").assertIsDisplayed()
        composeRule.onNodeWithTag("pick_file_button").assertIsDisplayed()
        composeRule.onNodeWithText("Your file is checked privately on this device. It is never executed or uploaded automatically.")
            .assertIsDisplayed()
        composeRule.onNodeWithTag("analyze_screen")
            .performScrollToNode(hasText("No files checked yet"))
        composeRule.onNodeWithText("No files checked yet").assertIsDisplayed()

        composeRule.onNodeWithTag("analyze_screen")
            .performScrollToNode(hasText("More checks"))
        composeRule.onNodeWithText("More checks").assertIsDisplayed()
        composeRule.onNodeWithTag("analyze_screen")
            .performScrollToNode(hasText("Check a link"))
        composeRule.onNodeWithText("Check a link").assertIsDisplayed()
        composeRule.onNodeWithTag("analyze_screen")
            .performScrollToNode(hasText("Scan a QR code"))
        composeRule.onNodeWithText("Scan a QR code").assertIsDisplayed()
    }

    @Test
    fun fileAnalysisDetail_hidesHashesByDefaultAndRevealsWhenTechnicalDetailsExpanded() {
        val sampleHash = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        val suspiciousRecord = sampleAnalysisRecord(
            id = "analysis-suspicious-1",
            fileName = "invoice.pdf",
            verdict = Verdict.SUSPICIOUS,
            sha256 = sampleHash,
            findings = listOf(
                Finding(
                    id = "finding-1",
                    code = "FS-GEN-001",
                    catalogVersion = 2,
                    module = SourceModule.FILE,
                    subjectKind = "FILE_ANALYSIS",
                    subjectId = "analysis-suspicious-1",
                    category = FindingCategory.STRUCTURE,
                    evidenceClass = EvidenceClass.HEURISTIC,
                    title = "File extension does not match detected content",
                    explanation = "Filename ends with .pdf, but the file header matches an Android app package.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.HIGH,
                    params = emptyMap(),
                    evidence = emptyList(),
                    ruleId = "GEN-EXT-MISMATCH",
                    engineVersion = "1.0.0",
                    createdAtUtcMs = 1_700_000_000_000L
                )
            )
        )
        val fakeRepo = FakeFileAnalysisRepository(listOf(suspiciousRecord))
        val vm = buildFileSleuthViewModel(fakeRepo, FakeSettingsRepository())

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                FileAnalysisDetailScreen(
                    analysisId = suspiciousRecord.id,
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        // Level 1: friendly verdict, scope notice, and plain-English findings visible
        composeRule.onNodeWithText("Needs a closer look").assertIsDisplayed()
        composeRule.onNodeWithText("Something needs a closer look.").assertIsDisplayed()
        composeRule.onNodeWithTag("file_detail_list")
            .performScrollToNode(hasText("File extension does not match detected content"))
        composeRule.onNodeWithText("File extension does not match detected content").assertIsDisplayed()

        // Level 2: hashes and finding codes hidden until expanded
        composeRule.onNodeWithTag("copy_sha256_button").assertDoesNotExist()
        composeRule.onNodeWithText(sampleHash).assertDoesNotExist()
        composeRule.onNodeWithText("FS-GEN-001", substring = true).assertDoesNotExist()

        // Scroll to and expand Technical details
        composeRule.onNodeWithTag("file_detail_list")
            .performScrollToNode(hasTestTag("technical_details_toggle"))
        composeRule.onNodeWithTag("technical_details_toggle").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("copy_sha256_button").assertExists()
        composeRule.onNodeWithTag("copy_sha1_button").assertExists()
        composeRule.onNodeWithTag("copy_md5_button").assertExists()
        composeRule.onNodeWithText(sampleHash).assertExists()
        composeRule.onNodeWithText("FS-GEN-001", substring = true).assertExists()
    }

    @Test
    fun fileAnalysisDetail_notFlaggedExplainsNoGuaranteeOfSafety() {
        val cleanRecord = sampleAnalysisRecord(
            id = "analysis-clean-1",
            fileName = "notes.txt",
            verdict = Verdict.NOT_FLAGGED,
            sha256 = "0".repeat(64),
            findings = emptyList()
        )
        val fakeRepo = FakeFileAnalysisRepository(listOf(cleanRecord))
        val vm = buildFileSleuthViewModel(fakeRepo, FakeSettingsRepository())

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                FileAnalysisDetailScreen(
                    analysisId = cleanRecord.id,
                    viewModel = vm,
                    onNavigateBack = {}
                )
            }
        }

        composeRule.onNodeWithText("No warning in basic checks").assertIsDisplayed()
        composeRule.onNodeWithText("No warning found in the basic checks.").assertIsDisplayed()
        composeRule.onNodeWithText(
            "These results do not prove the file is safe. Only the listed checks were completed.",
            substring = true
        ).assertIsDisplayed()
    }

    @Test
    fun protectScreen_surfacesObservableBasicsAndCollapsesAllPlatformLimitsUntilExpanded() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val capabilities = AndroidCapabilityInspector(context).inspectCurrentCapabilities()

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                MonitorScreen(capabilities = capabilities)
            }
        }

        composeRule.onNodeWithText("Device security").assertIsDisplayed()
        composeRule.onNodeWithTag("protect_open_device_audit").assertIsDisplayed()

        // Genuine observable checks are shown separately under Device basics
        composeRule.onNodeWithTag("monitor_screen")
            .performScrollToNode(hasText("Device basics"))
        composeRule.onNodeWithText("Screen lock").assertExists()

        // Network protection is calm and honest without a fake start button
        composeRule.onNodeWithTag("monitor_screen")
            .performScrollToNode(hasText("Network protection"))
        composeRule.onNodeWithText("Network protection").assertIsDisplayed()
        composeRule.onNodeWithText("Start protection", substring = true).assertDoesNotExist()

        // Advanced network & unobservable Android platform restrictions hidden by default
        composeRule.onNodeWithText("DNS-over-HTTPS", substring = true).assertDoesNotExist()
        composeRule.onNodeWithText("USB debugging visibility", substring = true).assertDoesNotExist()
        composeRule.onNodeWithText("Storage encryption visibility", substring = true).assertDoesNotExist()

        // Expand "What can SENTINEL check?"
        composeRule.onNodeWithTag("monitor_screen")
            .performScrollToNode(hasTestTag("monitor_coverage_toggle"))
        composeRule.onNodeWithText("What can SENTINEL check?").assertIsDisplayed()
        composeRule.onNodeWithTag("monitor_coverage_toggle").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithText("DNS-over-HTTPS", substring = true).assertExists()
        composeRule.onNodeWithText("USB debugging visibility", substring = true).assertExists()
        composeRule.onNodeWithText("Storage encryption visibility", substring = true).assertExists()
    }

    @Test
    fun activityScreen_filtersUpdateEmptyStatesCleanly() {
        val vm = CasesViewModel(
            caseRepository = FakeCaseRepository(),
            fileAnalysisRepository = FakeFileAnalysisRepository(),
            eventRepository = FakeEventRepository()
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                CasesScreen(viewModel = vm)
            }
        }

        composeRule.onNodeWithText("Nothing here yet").assertIsDisplayed()

        composeRule.onNodeWithTag("activity_filter_links").performClick()
        composeRule.onNodeWithText("No link checks yet").assertIsDisplayed()

        composeRule.onNodeWithTag("activity_filter_row")
            .performScrollToNode(hasTestTag("activity_filter_alerts"))
        composeRule.onNodeWithTag("activity_filter_alerts").performClick()
        composeRule.onNodeWithText("No security alerts").assertIsDisplayed()
    }

    @Test
    fun activityScreen_groupsFilesByDateAndNavigatesOnTap() {
        val now = System.currentTimeMillis()
        val todayRecord = sampleAnalysisRecord(
            id = "today-1",
            fileName = "receipt.pdf",
            verdict = Verdict.NOT_FLAGGED,
            sha256 = "b".repeat(64),
            findings = emptyList(),
            timestampMs = now
        )
        val vm = CasesViewModel(
            caseRepository = FakeCaseRepository(),
            fileAnalysisRepository = FakeFileAnalysisRepository(listOf(todayRecord)),
            eventRepository = FakeEventRepository()
        )
        var openedId: String? = null

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                CasesScreen(
                    viewModel = vm,
                    onOpenAnalysisDetail = { openedId = it }
                )
            }
        }

        composeRule.onNodeWithText("Today").assertIsDisplayed()
        composeRule.onNodeWithText("receipt.pdf").assertIsDisplayed().performClick()
        assertEquals("today-1", openedId)
    }

    @Test
    fun settingsScreen_requiresDoubleConfirmationBeforeWipeAndUpdatesTheme() {
        val fakeSettings = FakeSettingsRepository()
        val fakeMaintenance = FakeMaintenanceRepository()
        val vm = SettingsViewModel(
            settingsRepository = fakeSettings,
            wipeAllData = WipeAllDataUseCase(fakeMaintenance, DefaultDispatcherProvider())
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                SettingsScreen(viewModel = vm)
            }
        }

        // Theme chip selection works
        composeRule.onNodeWithTag("theme_chip_dark").performClick()
        composeRule.waitForIdle()
        assertEquals(ThemePreference.DARK, fakeSettings.current.themePreference)

        // Scroll to destructive section
        composeRule.onNodeWithTag("settings_screen")
            .performScrollToNode(hasTestTag("wipe_all_button"))
        composeRule.onNodeWithTag("wipe_all_button").performClick()

        // Step 1 confirmation shown; wipe NOT yet triggered
        composeRule.onNodeWithText("Delete all SENTINEL data?").assertIsDisplayed()
        assertEquals(0, fakeMaintenance.wipeCount)

        // Advance to Step 2 confirmation; wipe still NOT triggered
        composeRule.onNodeWithTag("wipe_step1_continue_button").performClick()
        composeRule.onNodeWithText("Confirm permanent deletion").assertIsDisplayed()
        assertEquals(0, fakeMaintenance.wipeCount)

        // Final confirmation triggers wipe
        composeRule.onNodeWithTag("confirm_wipe_all_button").performClick()
        composeRule.waitUntil(timeoutMillis = 3_000) { fakeMaintenance.wipeCount == 1 }
        assertEquals(1, fakeMaintenance.wipeCount)
    }

    @Test
    @Config(sdk = [36], qualifiers = "w320dp-h568dp")
    fun compactPhoneViewport_rendersHomeAndSettingsCleanly() {
        val fakeSettings = FakeSettingsRepository()
        val vm = SettingsViewModel(
            settingsRepository = fakeSettings,
            wipeAllData = WipeAllDataUseCase(FakeMaintenanceRepository(), DefaultDispatcherProvider())
        )

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.DARK) {
                SettingsScreen(viewModel = vm)
            }
        }

        composeRule.onNodeWithTag("settings_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("theme_chip_light").assertIsDisplayed()
        composeRule.onNodeWithTag("theme_chip_dark").assertIsDisplayed()
        composeRule.onNodeWithTag("theme_chip_system").assertIsDisplayed()
    }

    @Test
    fun layoutMetrics_adaptsCorrectlyAcrossAllScreenSizes() {
        val smallPhone = calculateSentinelLayoutMetrics(320.dp, 568.dp)
        assertEquals(SentinelWidthClass.COMPACT_SMALL, smallPhone.widthClass)
        assertTrue(smallPhone.isCompactSmall)
        assertFalse(smallPhone.useNavigationRail)
        assertFalse(smallPhone.useTwoColumnContent)

        val standardPhone = calculateSentinelLayoutMetrics(412.dp, 915.dp)
        assertEquals(SentinelWidthClass.COMPACT, standardPhone.widthClass)
        assertFalse(standardPhone.isCompactSmall)
        assertFalse(standardPhone.useNavigationRail)
        assertFalse(standardPhone.useTwoColumnContent)

        val landscapePhone = calculateSentinelLayoutMetrics(640.dp, 360.dp)
        assertEquals(SentinelWidthClass.MEDIUM, landscapePhone.widthClass)
        assertTrue(landscapePhone.useNavigationRail)
        assertTrue(landscapePhone.isShortHeight)
        assertFalse(landscapePhone.useTwoColumnContent)

        val largeTablet = calculateSentinelLayoutMetrics(1280.dp, 800.dp)
        assertEquals(SentinelWidthClass.EXPANDED, largeTablet.widthClass)
        assertTrue(largeTablet.useNavigationRail)
        assertTrue(largeTablet.useTwoColumnContent)
        assertFalse(largeTablet.isShortHeight)
    }

    @Test
    @Config(sdk = [36], qualifiers = "w320dp-h568dp")
    fun smallPhoneViewport_usesBottomBarAndNavigatesAllTabs() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val container = SentinelAppContainer(context)

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                SentinelAppShell(container = container)
            }
        }

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("home_screen").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("sentinel_nav_bar").assertIsDisplayed()
        composeRule.onNodeWithTag("sentinel_nav_rail").assertDoesNotExist()
        composeRule.onNodeWithTag("home_screen").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_analyze").performClick()
        composeRule.onNodeWithTag("analyze_screen").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_monitor").performClick()
        composeRule.onNodeWithTag("monitor_screen").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_cases").performClick()
        composeRule.onNodeWithTag("cases_screen").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_settings").performClick()
        composeRule.onNodeWithTag("settings_screen").assertIsDisplayed()
    }

    @Test
    @Config(sdk = [36], qualifiers = "w640dp-h360dp")
    fun landscapePhoneViewport_switchesToScrollableNavigationRail() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val container = SentinelAppContainer(context)

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                SentinelAppShell(container = container)
            }
        }

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("home_screen").fetchSemanticsNodes().isNotEmpty()
        }
        composeRule.onNodeWithTag("sentinel_nav_rail").assertIsDisplayed()
        composeRule.onNodeWithTag("sentinel_nav_bar").assertDoesNotExist()
        composeRule.onNodeWithTag("home_screen").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_analyze").performClick()
        composeRule.onNodeWithTag("analyze_screen").assertIsDisplayed()

        composeRule.onNodeWithTag("nav_monitor").performClick()
        composeRule.onNodeWithTag("monitor_screen").assertIsDisplayed()
    }

    @Test
    @Config(sdk = [36], qualifiers = "w1280dp-h800dp")
    fun largeTabletViewport_usesNavigationRailAndTwoColumnLayouts() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val container = SentinelAppContainer(context)

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                SentinelAppShell(container = container)
            }
        }

        composeRule.waitUntil(timeoutMillis = 5_000) {
            composeRule.onAllNodesWithTag("home_screen").fetchSemanticsNodes().isNotEmpty()
        }

        // Navigation rail replaces bottom bar on tablet screens
        composeRule.onNodeWithTag("sentinel_nav_rail").assertIsDisplayed()
        composeRule.onNodeWithTag("sentinel_nav_bar").assertDoesNotExist()

        // Home renders two-column layout: primary check card & upcoming capabilities visible together
        composeRule.onNodeWithTag("home_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Device security check is ready").assertIsDisplayed()
        composeRule.onNodeWithText("More ways to stay protected").assertIsDisplayed()

        // Scan renders file checker and link checker / recent section side-by-side
        composeRule.onNodeWithTag("nav_analyze").performClick()
        composeRule.onNodeWithTag("analyze_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Choose a file").assertIsDisplayed()
        composeRule.onNodeWithText("Check a link").assertIsDisplayed()

        // Protect renders Device security and Network protection side-by-side
        composeRule.onNodeWithTag("nav_monitor").performClick()
        composeRule.onNodeWithTag("monitor_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Device security").assertIsDisplayed()
        composeRule.onNodeWithText("Network protection").assertIsDisplayed()

        // Activity renders unified timeline and real filters without unfinished empty placeholders
        composeRule.onNodeWithTag("nav_cases").performClick()
        composeRule.onNodeWithTag("cases_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("activity_filter_all").assertIsDisplayed()
        composeRule.onNodeWithText("Saved investigations").assertDoesNotExist()

        // Settings renders Appearance and Data management side-by-side
        composeRule.onNodeWithTag("nav_settings").performClick()
        composeRule.onNodeWithTag("settings_screen").assertIsDisplayed()
        composeRule.onNodeWithText("Appearance").assertIsDisplayed()
        composeRule.onNodeWithText("Data management").assertIsDisplayed()
    }

    @Test
    @Config(sdk = [36], qualifiers = "w320dp-h568dp")
    fun largeFontScale_narrowViewport_rendersFileDetailCleanly() {
        val cleanRecord = sampleAnalysisRecord(
            id = "analysis-largefont-1",
            fileName = "quarterly_financial_statement_2026_final_review.pdf",
            verdict = Verdict.NOT_FLAGGED,
            sha256 = "c".repeat(64),
            findings = emptyList()
        )
        val fakeRepo = FakeFileAnalysisRepository(listOf(cleanRecord))
        val vm = buildFileSleuthViewModel(fakeRepo, FakeSettingsRepository())

        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(density = baseDensity.density, fontScale = 1.5f),
                LocalSentinelLayout provides calculateSentinelLayoutMetrics(320.dp, 568.dp)
            ) {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    FileAnalysisDetailScreen(
                        analysisId = cleanRecord.id,
                        viewModel = vm,
                        onNavigateBack = {}
                    )
                }
            }
        }

        composeRule.onNodeWithTag("file_detail_list").assertIsDisplayed()
        composeRule.onNodeWithText("No warning in basic checks").assertIsDisplayed()
        composeRule.onNodeWithText("quarterly_financial_statement_2026_final_review.pdf").assertExists()
    }

    @Test
    @Config(sdk = [36], qualifiers = "w320dp-h568dp")
    fun maxFontScale_2x_narrowViewport_longFilenameAndLayeredApk_rendersCleanlyWithoutClipping() {
        val longFileName = "extremely_long_untrusted_mobile_package_release_candidate_artifact_" +
            "segment_one_segment_two_segment_three_segment_four_build_20261211_universal.apk"
        val layeredRecord = sampleAnalysisRecord(
            id = "analysis-maxfont-2x",
            fileName = longFileName,
            verdict = Verdict.NOT_FLAGGED,
            sha256 = "f".repeat(64),
            findings = emptyList()
        ).copy(
            layeredClassification = LayeredFileClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = "apk",
                packageFormat = PackageFormat.APK_CANDIDATE,
                structureValidation = StructureValidationState.NOT_RUN,
                signatureStatus = SignatureStatus.NOT_CHECKED,
                summaryNote = "ZIP container with .apk extension; APK structure and signature were not checked."
            )
        )
        val fakeRepo = FakeFileAnalysisRepository(listOf(layeredRecord))
        val vm = buildFileSleuthViewModel(fakeRepo, FakeSettingsRepository())

        composeRule.setContent {
            val baseDensity = LocalDensity.current
            CompositionLocalProvider(
                LocalDensity provides Density(density = baseDensity.density, fontScale = 2.0f),
                LocalSentinelLayout provides calculateSentinelLayoutMetrics(320.dp, 568.dp)
            ) {
                SentinelTheme(themePreference = ThemePreference.DARK) {
                    FileAnalysisDetailScreen(
                        analysisId = layeredRecord.id,
                        viewModel = vm,
                        onNavigateBack = {}
                    )
                }
            }
        }

        composeRule.onNodeWithTag("file_detail_list").assertIsDisplayed()
        composeRule.onNodeWithTag("file_result_summary_banner").assertExists()
        composeRule.onNodeWithText("No warning in basic checks").assertExists()
        composeRule.onNodeWithTag("file_detail_list").performScrollToNode(hasTestTag("file_coverage_panel"))
        composeRule.onNodeWithTag("file_coverage_panel").assertExists()
        composeRule.onNodeWithTag("file_detail_list").performScrollToNode(hasTestTag("file_info_card"))
        composeRule.onNodeWithTag("file_info_card").assertExists()
        composeRule.onNodeWithTag("file_detail_list").performScrollToNode(hasTestTag("detail_remove_file_button"))
        composeRule.onNodeWithTag("detail_remove_file_button").assertExists()
    }

    private fun buildFileSleuthViewModel(
        fileRepo: FileAnalysisRepository,
        settingsRepo: SettingsRepository
    ): FileSleuthViewModel {
        val dispatchers = DefaultDispatcherProvider()
        val store = NoOpSampleStore()
        return FileSleuthViewModel(
            fileRepository = fileRepo,
            settingsRepository = settingsRepo,
            importAndAnalyzeFile = ImportAndAnalyzeFileUseCase(
                sampleStore = store,
                fileRepository = fileRepo,
                settingsRepository = settingsRepo,
                clock = SystemSentinelClock(),
                dispatchers = dispatchers
            ),
            deleteFileSample = DeleteFileSampleUseCase(
                sampleStore = store,
                fileRepository = fileRepo,
                dispatchers = dispatchers
            )
        )
    }

    private fun sampleAnalysisRecord(
        id: String,
        fileName: String,
        verdict: Verdict,
        sha256: String,
        findings: List<Finding>,
        status: AnalysisStatus = AnalysisStatus.COMPLETE,
        timestampMs: Long = 1_700_000_000_000L
    ): FileAnalysisRecord {
        return FileAnalysisRecord(
            id = id,
            sample = FileSample(
                id = "sample-$id",
                sha256 = sha256,
                sha1 = "1".repeat(40),
                md5 = "2".repeat(32),
                sizeBytes = 4096L,
                detectedType = if (verdict == Verdict.SUSPICIOUS) FileType.APK_ARCHIVE else FileType.TEXT_UTF8,
                signatureLabel = "ZIP/PK header",
                magicHexPreview = "50 4B 03 04",
                detectionConfidence = Confidence.HIGH,
                declaredMime = "application/pdf",
                firstOriginalName = fileName,
                origin = "SAF_PICKER",
                importedAtUtcMs = timestampMs,
                storedPath = "quarantine/sample-id.bin",
                storedUntilUtcMs = timestampMs + 604_800_000L,
                pinned = false
            ),
            startedAtUtcMs = timestampMs,
            completedAtUtcMs = timestampMs + 1_000L,
            status = status,
            verdict = verdict,
            isolationMode = IsolationMode.RESTRICTED_GENERIC,
            engineVersion = "1.0.0",
            rulesetVersion = "none",
            checksRun = listOf(
                "App-private quarantine copy via SAF",
                "Single-pass SHA-256/SHA-1/MD5 hashing",
                "Magic-byte file identification",
                "Filename extension & MIME consistency check"
            ),
            checksNotRun = listOf(
                "Deep APK/PDF/EXIF parsing (requires isolated process)"
            ),
            limitsHit = emptyList(),
            findings = findings
        )
    }

    private class FakeFileAnalysisRepository(
        initial: List<FileAnalysisRecord> = emptyList()
    ) : FileAnalysisRepository {
        private val records = MutableStateFlow(initial)
        override fun observeRecentAnalyses(limit: Int): Flow<List<FileAnalysisRecord>> =
            records.map { it.take(limit) }
        override fun observeAnalysisById(analysisId: String): Flow<FileAnalysisRecord?> =
            records.map { list -> list.firstOrNull { it.id == analysisId } }
        override fun observeSampleCount(): Flow<Int> = records.map { it.size }
        override suspend fun saveAnalysisBundle(record: FileAnalysisRecord, securityEvent: SecurityEvent) {
            records.value = listOf(record) + records.value
        }
        override suspend fun getSampleStoredPath(sampleId: String): String? =
            records.value.firstOrNull { it.sample.id == sampleId }?.sample?.storedPath
        override suspend fun deleteSampleAndAnalyses(sampleId: String) {
            records.value = records.value.filterNot { it.sample.id == sampleId }
        }
    }

    private class FakeSettingsRepository : SettingsRepository {
        private val state = MutableStateFlow(AppSettings())
        val current: AppSettings get() = state.value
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

    private class FakeCaseRepository : CaseRepository {
        override fun observeCases(): Flow<List<CaseSummary>> = MutableStateFlow(emptyList())
        override fun observeOpenCaseCount(): Flow<Int> = MutableStateFlow(0)
    }

    private class FakeEventRepository : EventRepository {
        override fun observeRecentEvents(limit: Int): Flow<List<SecurityEvent>> = MutableStateFlow(emptyList())
        override fun observeOpenAlertCount(): Flow<Int> = MutableStateFlow(0)
        override suspend fun recordEvent(
            event: SecurityEvent,
            evidenceRefKind: String?,
            evidenceRefId: String?
        ) = Unit
        override suspend fun updateAlertState(eventId: String, state: AlertState) = Unit
    }

    private class FakeMaintenanceRepository : MaintenanceRepository {
        var wipeCount: Int = 0
        override suspend fun wipeAllLocalData(): WipeReport {
            wipeCount += 1
            return WipeReport(
                quarantineFilesDeleted = 2,
                databaseCleared = true,
                settingsReset = true
            )
        }
    }

    private class NoOpSampleStore : SampleQuarantineStore {
        override suspend fun importFromUri(
            uriString: String,
            budget: ResourceBudget,
            onProgress: (ImportProgress) -> Unit
        ): Outcome<ImportedSampleData> = Outcome.Failure(DomainError.Unexpected("Unused in UI test"))

        override suspend fun deleteQuarantineFile(relativePath: String): Boolean = true
        override suspend fun deleteAllQuarantineFiles(): Int = 0
        override fun quarantineFileExists(relativePath: String): Boolean = false
    }
}
