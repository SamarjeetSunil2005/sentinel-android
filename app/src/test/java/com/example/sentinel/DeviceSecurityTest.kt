package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.repository.RoomDeviceAuditRepository
import com.example.sentinel.domain.platform.DevicePackageInspector
import com.example.sentinel.domain.usecase.ObserveDeviceAuditHistoryUseCase
import com.example.sentinel.domain.usecase.ObserveLatestDeviceAuditUseCase
import com.example.sentinel.domain.usecase.RunDeviceAuditUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.device.AppPermissionSnapshot
import com.example.sentinel.engine.device.AppSnapshot
import com.example.sentinel.engine.device.AppSpecialAccessSnapshot
import com.example.sentinel.engine.device.DeviceInspectionInput
import com.example.sentinel.engine.device.DevicePostureCheck
import com.example.sentinel.engine.device.DeviceSecurityAnalyzer
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.device.PermissionCategory
import com.example.sentinel.engine.device.PermissionClassifier
import com.example.sentinel.engine.device.PostureCheckState
import com.example.sentinel.engine.device.SpecialAccessState
import com.example.sentinel.engine.device.SpecialAccessType
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.feature.deviceaudit.DeviceAuditScreen
import com.example.sentinel.feature.deviceaudit.DeviceAuditViewModel
import com.example.sentinel.platform.packages.AndroidDevicePackageInspector
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class DeviceSecurityTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun permissionClassifier_coversAllRequiredCategoriesAndDistinguishesGrantedFromRequested() {
        assertEquals(PermissionCategory.CAMERA, PermissionClassifier.classify("android.permission.CAMERA"))
        assertEquals(PermissionCategory.MICROPHONE, PermissionClassifier.classify("android.permission.RECORD_AUDIO"))
        assertEquals(PermissionCategory.LOCATION, PermissionClassifier.classify("android.permission.ACCESS_FINE_LOCATION"))
        assertEquals(PermissionCategory.BACKGROUND_LOCATION, PermissionClassifier.classify("android.permission.ACCESS_BACKGROUND_LOCATION"))
        assertEquals(PermissionCategory.CONTACTS, PermissionClassifier.classify("android.permission.READ_CONTACTS"))
        assertEquals(PermissionCategory.SMS, PermissionClassifier.classify("android.permission.READ_SMS"))
        assertEquals(PermissionCategory.PHONE, PermissionClassifier.classify("android.permission.READ_CALL_LOG"))
        assertEquals(PermissionCategory.STORAGE, PermissionClassifier.classify("android.permission.READ_MEDIA_IMAGES"))
        assertEquals(PermissionCategory.NOTIFICATIONS, PermissionClassifier.classify("android.permission.POST_NOTIFICATIONS"))
        assertEquals(PermissionCategory.ACCESSIBILITY, PermissionClassifier.classify("android.permission.BIND_ACCESSIBILITY_SERVICE"))
        assertEquals(PermissionCategory.DEVICE_ADMIN, PermissionClassifier.classify("android.permission.BIND_DEVICE_ADMIN"))
        assertEquals(PermissionCategory.OVERLAY, PermissionClassifier.classify("android.permission.SYSTEM_ALERT_WINDOW"))
        assertEquals(PermissionCategory.USAGE_ACCESS, PermissionClassifier.classify("android.permission.PACKAGE_USAGE_STATS"))
        assertEquals(PermissionCategory.INSTALL_UNKNOWN_APPS, PermissionClassifier.classify("android.permission.REQUEST_INSTALL_PACKAGES"))

        val requestedOnly = PermissionClassifier.toSnapshot("android.permission.CAMERA", granted = false)
        assertTrue(requestedOnly.requested)
        assertEquals(false, requestedOnly.granted)
        assertTrue(requestedOnly.isSensitive)
    }

    @Test
    fun analyzer_neverMarksAppSuspiciousMerelyForRequestingDangerousPermissions() {
        val benignAppWithRequests = AppSnapshot(
            packageName = "org.example.cameraapp",
            appName = "Friendly Camera",
            versionName = "2.1.0",
            versionCode = 21L,
            isSystemApp = false,
            targetSdk = 35,
            minSdk = 26,
            installedAtUtcMs = 1_700_000_000_000L,
            updatedAtUtcMs = 1_700_000_000_000L,
            installerPackage = "com.android.vending",
            signingCertSha256 = "a".repeat(64),
            isDebuggable = false,
            permissions = listOf(
                PermissionClassifier.toSnapshot("android.permission.CAMERA", granted = false),
                PermissionClassifier.toSnapshot("android.permission.RECORD_AUDIO", granted = false),
                PermissionClassifier.toSnapshot("android.permission.ACCESS_FINE_LOCATION", granted = false)
            ),
            specialAccess = SpecialAccessType.entries.map {
                AppSpecialAccessSnapshot(it, SpecialAccessState.NOT_GRANTED, "Not granted")
            }
        )

        val evaluation = DeviceSecurityAnalyzer.evaluate(
            input = DeviceInspectionInput(
                completeness = InventoryCompleteness.FULL,
                completenessReason = "Full list",
                androidVersion = "16",
                apiLevel = 36,
                securityPatch = "2026-10-05",
                screenLockSecure = true,
                biometricStatus = "Enrolled",
                postureChecks = emptyList(),
                apps = listOf(benignAppWithRequests)
            )
        )

        assertTrue(
            "Requesting dangerous permissions alone must not generate suspicious findings",
            evaluation.findings.isEmpty()
        )
    }

    @Test
    fun androidInspector_reportsPartialCompletenessOnApi36AndEnforcesMandatoryUnobservableChecks() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val inspector = AndroidDevicePackageInspector(context)
        val result = inspector.inspectDevice()

        // Android 11+ (API 36) without QUERY_ALL_PACKAGES must report PARTIAL honestly
        assertEquals(InventoryCompleteness.PARTIAL, result.completeness)
        assertTrue(result.completenessReason.contains("QUERY_ALL_PACKAGES"))

        // Mandatory UNOBSERVABLE checks must NEVER be inferred disabled or flagged as warnings
        val unobservableIds = listOf(
            "posture_adb",
            "posture_dev_options",
            "posture_storage_encryption",
            "posture_play_protect"
        )
        for (id in unobservableIds) {
            val check = result.postureChecks.firstOrNull { it.id == id }
            assertNotNull("Expected mandatory posture check $id", check)
            assertEquals("Check $id must be UNOBSERVABLE", PostureCheckState.UNOBSERVABLE, check!!.state)
        }
    }

    @Test
    fun runDeviceAudit_persistsToRoomComputesDiffAndTrimsBeyondTenAudits() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val repo = RoomDeviceAuditRepository(db)
            var currentTime = 1_700_000_000_000L
            val fakeClock = object : SentinelClock {
                override fun nowUtcMs(): Long {
                    currentTime += 60_000L
                    return currentTime
                }
            }

            var includeDebuggableApp = false
            val fakeInspector = object : DevicePackageInspector {
                override suspend fun inspectDevice(): DeviceInspectionInput {
                    val baseApp = AppSnapshot(
                        packageName = "org.example.notes",
                        appName = "Notes",
                        versionName = "1.0",
                        versionCode = 1L,
                        isSystemApp = false,
                        targetSdk = 35,
                        minSdk = 26,
                        installedAtUtcMs = 1_690_000_000_000L,
                        updatedAtUtcMs = 1_690_000_000_000L,
                        installerPackage = "com.android.vending",
                        signingCertSha256 = "1".repeat(64),
                        isDebuggable = false,
                        permissions = listOf(
                            AppPermissionSnapshot(
                                permissionName = "android.permission.CAMERA",
                                category = PermissionCategory.CAMERA,
                                requested = true,
                                granted = includeDebuggableApp,
                                isSensitive = true
                            )
                        ),
                        specialAccess = listOf(
                            AppSpecialAccessSnapshot(
                                type = SpecialAccessType.DISPLAY_OVER_APPS,
                                state = SpecialAccessState.UNOBSERVABLE,
                                detail = "Restricted by Android"
                            )
                        )
                    )
                    val apps = buildList {
                        add(baseApp)
                        if (includeDebuggableApp) {
                            add(
                                baseApp.copy(
                                    packageName = "org.example.devtool",
                                    appName = "Dev Tool",
                                    isDebuggable = true
                                )
                            )
                        }
                    }
                    return DeviceInspectionInput(
                        completeness = InventoryCompleteness.PARTIAL,
                        completenessReason = "Android 11+ visibility limit.",
                        androidVersion = "16",
                        apiLevel = 36,
                        securityPatch = "2026-10-05",
                        screenLockSecure = true,
                        biometricStatus = "Enrolled",
                        postureChecks = listOf(
                            DevicePostureCheck(
                                id = "posture_adb",
                                title = "USB debugging (ADB)",
                                valueLabel = "Restricted by Android",
                                state = PostureCheckState.UNOBSERVABLE,
                                explanation = "Restricted"
                            )
                        ),
                        apps = apps
                    )
                }
            }

            val useCase = RunDeviceAuditUseCase(
                inspector = fakeInspector,
                repository = repo,
                clock = fakeClock,
                dispatchers = DefaultDispatcherProvider()
            )

            // First audit
            val firstOutcome = useCase()
            assertTrue(firstOutcome is Outcome.Success)
            val firstRecord = (firstOutcome as Outcome.Success).value
            assertEquals(1, firstRecord.apps.size)
            assertEquals(null, firstRecord.diff)

            // Second audit with a new debuggable app + newly granted Camera permission
            includeDebuggableApp = true
            val secondOutcome = useCase()
            assertTrue(secondOutcome is Outcome.Success)
            val secondRecord = (secondOutcome as Outcome.Success).value
            assertEquals(2, secondRecord.apps.size)
            val diff = secondRecord.diff
            assertNotNull(diff)
            assertEquals(listOf("org.example.devtool"), diff!!.addedPackages)
            assertEquals(1, diff.newlyGrantedPermissionsCount)
            assertTrue(secondRecord.findings.any { it.code == "DEV-APP-001" && it.severity == Severity.MEDIUM })

            // Verify persisted reload from Room
            val reloaded = repo.observeLatestAudit().first()
            assertNotNull(reloaded)
            assertEquals(secondRecord.id, reloaded!!.id)
            assertEquals(2, reloaded.apps.size)
            assertTrue(reloaded.findings.any { it.params["remediation"]?.isNotBlank() == true })

            // Run 10 more audits to confirm retention caps at latest 10
            repeat(10) { useCase() }
            val history = repo.observeAuditHistory(limit = 20).first()
            assertEquals(10, history.size)
        } finally {
            db.close()
        }
    }

    @Test
    fun deviceAuditScreen_runsCheckDisplaysAppsAndFiltersBySearch() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val repo = RoomDeviceAuditRepository(db)
            val inspector = AndroidDevicePackageInspector(context)
            val vm = DeviceAuditViewModel(
                runDeviceAudit = RunDeviceAuditUseCase(
                    inspector = inspector,
                    repository = repo,
                    clock = object : SentinelClock {
                        override fun nowUtcMs(): Long = System.currentTimeMillis()
                    },
                    dispatchers = DefaultDispatcherProvider()
                ),
                observeLatestAudit = ObserveLatestDeviceAuditUseCase(repo),
                observeAuditHistory = ObserveDeviceAuditHistoryUseCase(repo),
                repository = repo
            )

            var openedPkg: String? = null
            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    DeviceAuditScreen(
                        viewModel = vm,
                        onOpenAppDetail = { _, pkg -> openedPkg = pkg }
                    )
                }
            }

            composeRule.onNodeWithText("Your device").assertIsDisplayed()
            composeRule.onNodeWithText("Understand your apps and their permissions.").assertIsDisplayed()
            composeRule.onNodeWithTag("device_audit_run_button").performClick()

            composeRule.waitUntil(timeoutMillis = 5_000) {
                composeRule.onAllNodesWithText("Partial app list").fetchSemanticsNodes().isNotEmpty()
            }

            composeRule.onAllNodesWithText("Partial app list").onFirst().assertIsDisplayed()
            composeRule.onNodeWithTag("device_audit_screen")
                .performScrollToNode(hasTestTag("device_app_search"))
            composeRule.onNodeWithTag("device_app_search").assertIsDisplayed()
            composeRule.onNodeWithTag("device_app_search").performTextInput("zzznonexistent")
            composeRule.waitForIdle()
            assertFalse(openedPkg != null)
        } finally {
            db.close()
        }
    }

    @Test
    fun androidInspector_handlesNullAndShortRequestedPermissionsFlagsAndBiometricCodes() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val inspector = AndroidDevicePackageInspector(context)

        val pkgNullFlags = android.content.pm.PackageInfo().apply {
            packageName = "org.example.nullflags"
            requestedPermissions = arrayOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO")
            requestedPermissionsFlags = null
        }
        val extractedNull = inspector.extractPermissions(pkgNullFlags)
        assertEquals(2, extractedNull.size)
        assertTrue(extractedNull.all { it.granted == null })

        val pkgShortFlags = android.content.pm.PackageInfo().apply {
            packageName = "org.example.shortflags"
            requestedPermissions = arrayOf("android.permission.CAMERA", "android.permission.READ_SMS")
            requestedPermissionsFlags = intArrayOf(android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED)
        }
        val extractedShort = inspector.extractPermissions(pkgShortFlags)
        assertEquals(true, extractedShort[0].granted)
        assertEquals(null, extractedShort[1].granted)

        val secUpdate = AndroidDevicePackageInspector.mapBiometricCode(
            result = android.hardware.biometrics.BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED,
            sdkInt = android.os.Build.VERSION_CODES.R
        )
        assertEquals("Security update required", secUpdate.first)
        assertEquals(PostureCheckState.ATTENTION, secUpdate.second)

        val enrolled = AndroidDevicePackageInspector.mapBiometricCode(
            result = android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS,
            sdkInt = android.os.Build.VERSION_CODES.TIRAMISU
        )
        assertEquals("Enrolled", enrolled.first)
        assertEquals(PostureCheckState.PASS, enrolled.second)
    }

    @Test
    fun analyzer_distinguishesMultipleFindingsOnSingleAppFromAffectedAppCount() {
        val multiIssueApp = AppSnapshot(
            packageName = "org.example.risky",
            appName = "Risky Utility",
            versionName = "1.0",
            versionCode = 1L,
            isSystemApp = false,
            targetSdk = 22,
            minSdk = 21,
            installedAtUtcMs = 1_700_000_000_000L,
            updatedAtUtcMs = 1_700_000_000_000L,
            installerPackage = null,
            signingCertSha256 = "b".repeat(64),
            isDebuggable = true,
            permissions = listOf(
                PermissionClassifier.toSnapshot("android.permission.READ_SMS", granted = true),
                PermissionClassifier.toSnapshot("android.permission.ACCESS_BACKGROUND_LOCATION", granted = true)
            ),
            specialAccess = listOf(
                AppSpecialAccessSnapshot(SpecialAccessType.ACCESSIBILITY_SERVICE, SpecialAccessState.GRANTED, "Enabled"),
                AppSpecialAccessSnapshot(SpecialAccessType.DEVICE_ADMIN, SpecialAccessState.GRANTED, "Active")
            )
        )
        val evaluation = DeviceSecurityAnalyzer.evaluate(
            DeviceInspectionInput(
                completeness = InventoryCompleteness.PARTIAL,
                completenessReason = "Android 11+ visibility",
                androidVersion = "13",
                apiLevel = 33,
                securityPatch = "2026-09-05",
                screenLockSecure = true,
                biometricStatus = "Enrolled",
                postureChecks = emptyList(),
                apps = listOf(multiIssueApp)
            )
        )
        val appFindings = evaluation.findings.filter { !it.params["package_name"].isNullOrBlank() }
        val distinctAffectedApps = appFindings.mapNotNull { it.params["package_name"] }.toSet().size
        assertTrue("Expected multiple findings for single app, got ${appFindings.size}", appFindings.size >= 3)
        assertEquals("Distinct affected app count must remain 1", 1, distinctAffectedApps)
        assertEquals(setOf("org.example.risky"), appFindings.mapNotNull { it.params["package_name"] }.toSet())
    }
}
