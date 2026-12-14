package com.example.sentinel.engine.device

import com.example.sentinel.engine.model.Finding

enum class InventoryCompleteness {
    FULL,
    PARTIAL,
    UNAVAILABLE
}

enum class PermissionCategory(
    val displayName: String,
    val plainDescription: String,
    val isSensitive: Boolean
) {
    CAMERA(
        displayName = "Camera",
        plainDescription = "Can take photos or record video.",
        isSensitive = true
    ),
    MICROPHONE(
        displayName = "Microphone",
        plainDescription = "Can record audio.",
        isSensitive = true
    ),
    LOCATION(
        displayName = "Location",
        plainDescription = "Can access your device location while in use.",
        isSensitive = true
    ),
    BACKGROUND_LOCATION(
        displayName = "Background location",
        plainDescription = "Can access your location even when the app is closed.",
        isSensitive = true
    ),
    CONTACTS(
        displayName = "Contacts",
        plainDescription = "Can view or edit your saved contacts.",
        isSensitive = true
    ),
    SMS(
        displayName = "SMS",
        plainDescription = "Can read, receive, or send text messages.",
        isSensitive = true
    ),
    PHONE(
        displayName = "Phone",
        plainDescription = "Can view call logs, phone status, or place calls.",
        isSensitive = true
    ),
    STORAGE(
        displayName = "Storage & media",
        plainDescription = "Can read or modify files, photos, or media on this device.",
        isSensitive = true
    ),
    NOTIFICATIONS(
        displayName = "Notifications",
        plainDescription = "Can post notifications on your device.",
        isSensitive = false
    ),
    ACCESSIBILITY(
        displayName = "Accessibility",
        plainDescription = "Can observe screen content or perform actions on your behalf.",
        isSensitive = true
    ),
    DEVICE_ADMIN(
        displayName = "Device administration",
        plainDescription = "Can enforce device policies such as locking or wiping the device.",
        isSensitive = true
    ),
    OVERLAY(
        displayName = "Display over other apps",
        plainDescription = "Can draw windows on top of other apps.",
        isSensitive = true
    ),
    USAGE_ACCESS(
        displayName = "Usage access",
        plainDescription = "Can see which apps you use and how often.",
        isSensitive = true
    ),
    INSTALL_UNKNOWN_APPS(
        displayName = "Install unknown apps",
        plainDescription = "Can prompt to install APK files outside an app store.",
        isSensitive = true
    ),
    OTHER(
        displayName = "Other permissions",
        plainDescription = "Standard system or feature permissions.",
        isSensitive = false
    )
}

enum class SpecialAccessType(
    val displayName: String,
    val plainDescription: String
) {
    ACCESSIBILITY_SERVICE(
        displayName = "Accessibility service",
        plainDescription = "Can read screen content and assist with controls across apps."
    ),
    NOTIFICATION_LISTENER(
        displayName = "Notification access",
        plainDescription = "Can read incoming notifications, including messages and codes."
    ),
    DEVICE_ADMIN(
        displayName = "Device administrator",
        plainDescription = "Can manage security policies or lock the device."
    ),
    DISPLAY_OVER_APPS(
        displayName = "Display over other apps",
        plainDescription = "Can draw floating content on top of other apps."
    ),
    USAGE_ACCESS(
        displayName = "Usage access",
        plainDescription = "Can monitor app usage history on the device."
    ),
    INSTALL_UNKNOWN_APPS(
        displayName = "Install unknown apps",
        plainDescription = "Can initiate installation of APK packages."
    )
}

enum class SpecialAccessState {
    GRANTED,
    NOT_GRANTED,
    UNOBSERVABLE
}

enum class PostureCheckState {
    PASS,
    ATTENTION,
    INFO,
    UNOBSERVABLE
}

data class DevicePostureCheck(
    val id: String,
    val title: String,
    val valueLabel: String,
    val state: PostureCheckState,
    val explanation: String,
    val remediation: String? = null
)

data class AppPermissionSnapshot(
    val permissionName: String,
    val category: PermissionCategory,
    val requested: Boolean,
    val granted: Boolean?,
    val isSensitive: Boolean
)

data class AppSpecialAccessSnapshot(
    val type: SpecialAccessType,
    val state: SpecialAccessState,
    val detail: String
)

data class AppSnapshot(
    val packageName: String,
    val appName: String,
    val versionName: String?,
    val versionCode: Long,
    val isSystemApp: Boolean,
    val targetSdk: Int,
    val minSdk: Int?,
    val installedAtUtcMs: Long?,
    val updatedAtUtcMs: Long?,
    val installerPackage: String?,
    val signingCertSha256: String?,
    val isDebuggable: Boolean?,
    val permissions: List<AppPermissionSnapshot>,
    val specialAccess: List<AppSpecialAccessSnapshot>
) {
    val grantedSensitiveCategories: Set<PermissionCategory>
        get() = permissions
            .filter { it.granted == true && it.isSensitive }
            .map { it.category }
            .toSet()

    val requestedSensitiveCategories: Set<PermissionCategory>
        get() = permissions
            .filter { it.requested && it.isSensitive }
            .map { it.category }
            .toSet()

    val grantedSpecialAccessTypes: Set<SpecialAccessType>
        get() = specialAccess
            .filter { it.state == SpecialAccessState.GRANTED }
            .map { it.type }
            .toSet()
}

data class DeviceAuditDiff(
    val previousAuditId: String,
    val previousAuditCompletedAtUtcMs: Long,
    val addedPackages: List<String>,
    val removedPackages: List<String>,
    val newlyGrantedPermissionsCount: Int,
    val newFindingsCount: Int,
    val resolvedFindingsCount: Int
)

data class DeviceAuditRecord(
    val id: String,
    val startedAtUtcMs: Long,
    val completedAtUtcMs: Long,
    val completeness: InventoryCompleteness,
    val completenessReason: String,
    val androidVersion: String,
    val apiLevel: Int,
    val securityPatch: String?,
    val screenLockSecure: Boolean?,
    val biometricStatus: String,
    val postureChecks: List<DevicePostureCheck>,
    val apps: List<AppSnapshot>,
    val findings: List<Finding>,
    val diff: DeviceAuditDiff? = null
) {
    val attentionFindingCount: Int
        get() = findings.count { it.severity.rank >= 2 } // MEDIUM, HIGH, CRITICAL

    val affectedAppsCount: Int
        get() = findings.mapNotNull { it.params["package_name"]?.takeIf { pkg -> pkg.isNotBlank() } }.distinct().size

    val attentionAppsCount: Int
        get() = findings
            .filter { it.severity.rank >= 2 }
            .mapNotNull { it.params["package_name"]?.takeIf { pkg -> pkg.isNotBlank() } }
            .distinct()
            .size

    val specialAccessAppsCount: Int
        get() = apps.count { it.grantedSpecialAccessTypes.isNotEmpty() }

    fun toSummary(): DeviceAuditSummary = DeviceAuditSummary(
        id = id,
        completedAtUtcMs = completedAtUtcMs,
        completeness = completeness,
        appsReviewedCount = apps.size,
        findingsCount = findings.size,
        attentionFindingCount = attentionFindingCount,
        specialAccessAppsCount = specialAccessAppsCount,
        affectedAppsCount = affectedAppsCount,
        attentionAppsCount = attentionAppsCount
    )
}

data class DeviceAuditSummary(
    val id: String,
    val completedAtUtcMs: Long,
    val completeness: InventoryCompleteness,
    val appsReviewedCount: Int,
    val findingsCount: Int,
    val attentionFindingCount: Int,
    val specialAccessAppsCount: Int,
    val affectedAppsCount: Int = 0,
    val attentionAppsCount: Int = 0
)
