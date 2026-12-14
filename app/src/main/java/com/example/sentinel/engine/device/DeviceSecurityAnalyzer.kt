package com.example.sentinel.engine.device

import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.Severity

data class DeviceInspectionInput(
    val completeness: InventoryCompleteness,
    val completenessReason: String,
    val androidVersion: String,
    val apiLevel: Int,
    val securityPatch: String?,
    val screenLockSecure: Boolean?,
    val biometricStatus: String,
    val postureChecks: List<DevicePostureCheck>,
    val apps: List<AppSnapshot>
)

data class DeviceSecurityEvaluation(
    val findings: List<FindingDraft>,
    val diff: DeviceAuditDiff?
)

/**
 * Pure Kotlin Device Security assessment engine.
 *
 * Security & Honesty Rules:
 * - Never marks an application suspicious merely because it requests a dangerous permission.
 * - Never treats UNOBSERVABLE Android restrictions (ADB, Developer Options, Storage Encryption,
 *   Play Protect) as security warnings or infers them disabled.
 * - Every finding includes understandable impact, remediation, evidence, and detection source.
 */
object DeviceSecurityAnalyzer {

    private const val LEGACY_TARGET_SDK_THRESHOLD = 29

    fun evaluate(
        input: DeviceInspectionInput,
        previousAudit: DeviceAuditRecord? = null
    ): DeviceSecurityEvaluation {
        val findings = mutableListOf<FindingDraft>()

        // 1. Screen lock posture check (only if explicitly observed as false; null = UNOBSERVABLE)
        if (input.screenLockSecure == false) {
            findings += FindingDraft(
                code = "DEV-POSTURE-001",
                category = FindingCategory.CAPABILITY,
                evidenceClass = EvidenceClass.OBSERVATION,
                title = "No secure screen lock detected",
                explanation = "Android reports that this phone does not currently have a PIN, pattern, or password lock enabled.",
                severity = Severity.HIGH,
                confidence = Confidence.HIGH,
                params = mapOf(
                    "impact" to "Anyone with physical access to your phone could open your apps and personal data.",
                    "remediation" to "Open Android Settings > Security > Screen lock and set a PIN, password, or pattern.",
                    "detection_source" to "KeyguardManager.isDeviceSecure"
                ),
                evidence = listOf(
                    Evidence(
                        evidenceClass = EvidenceClass.OBSERVATION,
                        label = "Screen lock status",
                        value = "Not secured (KeyguardManager.isDeviceSecure = false)"
                    )
                )
            )
        }

        // 2. Package visibility completeness disclosure (informational, never a warning)
        if (input.completeness == InventoryCompleteness.PARTIAL) {
            findings += FindingDraft(
                code = "DEV-VISIBILITY-001",
                category = FindingCategory.CAPABILITY,
                evidenceClass = EvidenceClass.OBSERVATION,
                title = "Partial app list due to Android privacy rules",
                explanation = input.completenessReason,
                severity = Severity.INFO,
                confidence = Confidence.HIGH,
                params = mapOf(
                    "impact" to "Some background services or non-launcher packages may not appear in this list.",
                    "remediation" to "You can review all installed packages anytime in Android Settings > Apps.",
                    "detection_source" to "Android PackageManager visibility rules"
                ),
                evidence = listOf(
                    Evidence(
                        evidenceClass = EvidenceClass.OBSERVATION,
                        label = "Inventory completeness",
                        value = "PARTIAL (${input.apps.size} visible app(s))"
                    )
                )
            )
        } else if (input.completeness == InventoryCompleteness.UNAVAILABLE) {
            findings += FindingDraft(
                code = "DEV-VISIBILITY-002",
                category = FindingCategory.CAPABILITY,
                evidenceClass = EvidenceClass.OBSERVATION,
                title = "App inventory unavailable",
                explanation = input.completenessReason,
                severity = Severity.LOW,
                confidence = Confidence.HIGH,
                params = mapOf(
                    "impact" to "SENTINEL could not inspect installed applications during this check.",
                    "remediation" to "Try running the device check again or inspect apps directly in Android Settings.",
                    "detection_source" to "Android PackageManager"
                ),
                evidence = listOf(
                    Evidence(
                        evidenceClass = EvidenceClass.OBSERVATION,
                        label = "Inventory completeness",
                        value = "UNAVAILABLE"
                    )
                )
            )
        }

        // 3. Per-application observable checks (never flag merely for requesting dangerous permissions)
        for (app in input.apps) {
            // User-installed debuggable app
            if (!app.isSystemApp && app.isDebuggable == true) {
                findings += FindingDraft(
                    code = "DEV-APP-001",
                    category = FindingCategory.STRUCTURE,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "${app.appName} is built in debug mode",
                    explanation = "This user-installed app has Android's debuggable flag enabled, which is uncommon for finished store releases.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.HIGH,
                    params = mapOf(
                        "package_name" to app.packageName,
                        "impact" to "Debug builds can expose extra internal data if connected to debugging tools.",
                        "remediation" to "Verify that you intentionally installed a development build, or replace it with an official release.",
                        "detection_source" to "ApplicationInfo.FLAG_DEBUGGABLE"
                    ),
                    evidence = listOf(
                        Evidence(
                            evidenceClass = EvidenceClass.OBSERVATION,
                            label = "Package",
                            value = "${app.packageName} (debuggable=true)"
                        )
                    )
                )
            }

            // Active elevated special access for user-installed apps
            val enabledAccessibility = app.specialAccess.any {
                it.type == SpecialAccessType.ACCESSIBILITY_SERVICE && it.state == SpecialAccessState.GRANTED
            }
            if (!app.isSystemApp && enabledAccessibility) {
                findings += FindingDraft(
                    code = "DEV-ACCESS-001",
                    category = FindingCategory.CAPABILITY,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "${app.appName} has active Accessibility access",
                    explanation = "This app has an enabled Android Accessibility service, which allows it to observe screen content and interact with controls.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.HIGH,
                    params = mapOf(
                        "package_name" to app.packageName,
                        "impact" to "Accessibility services can read sensitive information shown on screen across other apps.",
                        "remediation" to "Review Android Settings > Accessibility and turn off services you do not recognize or need.",
                        "detection_source" to "AccessibilityManager.getEnabledAccessibilityServiceList"
                    ),
                    evidence = listOf(
                        Evidence(
                            evidenceClass = EvidenceClass.OBSERVATION,
                            label = "Enabled Accessibility Service",
                            value = app.packageName
                        )
                    )
                )
            }

            val activeDeviceAdmin = app.specialAccess.any {
                it.type == SpecialAccessType.DEVICE_ADMIN && it.state == SpecialAccessState.GRANTED
            }
            if (!app.isSystemApp && activeDeviceAdmin) {
                findings += FindingDraft(
                    code = "DEV-ACCESS-002",
                    category = FindingCategory.CAPABILITY,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "${app.appName} is an active Device Administrator",
                    explanation = "This app holds active Android Device Administrator privileges.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.HIGH,
                    params = mapOf(
                        "package_name" to app.packageName,
                        "impact" to "Device administrator apps can lock your screen, enforce policies, or resist uninstallation until deactivated.",
                        "remediation" to "Check Android Settings > Security > Device admin apps and confirm you trust this app.",
                        "detection_source" to "DevicePolicyManager.activeAdmins"
                    ),
                    evidence = listOf(
                        Evidence(
                            evidenceClass = EvidenceClass.OBSERVATION,
                            label = "Active Device Admin",
                            value = app.packageName
                        )
                    )
                )
            }

            val notificationListener = app.specialAccess.any {
                it.type == SpecialAccessType.NOTIFICATION_LISTENER && it.state == SpecialAccessState.GRANTED
            }
            if (!app.isSystemApp && notificationListener) {
                findings += FindingDraft(
                    code = "DEV-ACCESS-003",
                    category = FindingCategory.CAPABILITY,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "${app.appName} can read your notifications",
                    explanation = "This app is enabled as a Notification Listener and can inspect incoming notifications.",
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    params = mapOf(
                        "package_name" to app.packageName,
                        "impact" to "Notification access can reveal message previews and one-time verification codes.",
                        "remediation" to "Confirm this app needs notification access in Android Settings > Notifications > Notification read, reply & control.",
                        "detection_source" to "NotificationManagerCompat.getEnabledListenerPackages"
                    ),
                    evidence = listOf(
                        Evidence(
                            evidenceClass = EvidenceClass.OBSERVATION,
                            label = "Notification Listener",
                            value = app.packageName
                        )
                    )
                )
            }

            // Outdated targetSdk on user-installed apps
            if (!app.isSystemApp && app.targetSdk in 1 until LEGACY_TARGET_SDK_THRESHOLD) {
                findings += FindingDraft(
                    code = "DEV-APP-002",
                    category = FindingCategory.STRUCTURE,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "${app.appName} targets an older Android version",
                    explanation = "This app targets Android API ${app.targetSdk}, which predates newer Android privacy and scoped-storage protections.",
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    params = mapOf(
                        "package_name" to app.packageName,
                        "impact" to "Older app targets may miss modern Android runtime permission and isolation safeguards.",
                        "remediation" to "Check for an updated version from a trusted source, or uninstall the app if you no longer use it.",
                        "detection_source" to "ApplicationInfo.targetSdkVersion"
                    ),
                    evidence = listOf(
                        Evidence(
                            evidenceClass = EvidenceClass.OBSERVATION,
                            label = "Target SDK",
                            value = "${app.packageName} targets API ${app.targetSdk}"
                        )
                    )
                )
            }
        }

        val diff = previousAudit?.let { prev ->
            computeDiff(previous = prev, currentApps = input.apps, currentFindings = findings)
        }

        return DeviceSecurityEvaluation(
            findings = findings,
            diff = diff
        )
    }

    private fun computeDiff(
        previous: DeviceAuditRecord,
        currentApps: List<AppSnapshot>,
        currentFindings: List<FindingDraft>
    ): DeviceAuditDiff {
        val prevAppsByPkg = previous.apps.associateBy { it.packageName }
        val currAppsByPkg = currentApps.associateBy { it.packageName }

        val added = (currAppsByPkg.keys - prevAppsByPkg.keys).sorted()
        val removed = (prevAppsByPkg.keys - currAppsByPkg.keys).sorted()

        var newlyGrantedPerms = 0
        for ((pkg, currApp) in currAppsByPkg) {
            val prevApp = prevAppsByPkg[pkg] ?: continue
            val prevGranted = prevApp.permissions.filter { it.granted == true }.map { it.permissionName }.toSet()
            val currGranted = currApp.permissions.filter { it.granted == true }.map { it.permissionName }.toSet()
            newlyGrantedPerms += (currGranted - prevGranted).size
        }

        val prevFindingKeys = previous.findings.map { "${it.code}:${it.params["package_name"].orEmpty()}" }.toSet()
        val currFindingKeys = currentFindings.map { "${it.code}:${it.params["package_name"].orEmpty()}" }.toSet()

        return DeviceAuditDiff(
            previousAuditId = previous.id,
            previousAuditCompletedAtUtcMs = previous.completedAtUtcMs,
            addedPackages = added,
            removedPackages = removed,
            newlyGrantedPermissionsCount = newlyGrantedPerms,
            newFindingsCount = (currFindingKeys - prevFindingKeys).size,
            resolvedFindingsCount = (prevFindingKeys - currFindingKeys).size
        )
    }
}
