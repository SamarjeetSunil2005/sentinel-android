package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "device_audits",
    indices = [
        Index(name = "idx_device_audits_completed", value = ["completed_at_utc_ms"])
    ]
)
data class DeviceAuditEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "started_at_utc_ms") val startedAtUtcMs: Long,
    @ColumnInfo(name = "completed_at_utc_ms") val completedAtUtcMs: Long,
    val completeness: String,
    @ColumnInfo(name = "completeness_reason") val completenessReason: String,
    @ColumnInfo(name = "android_version") val androidVersion: String,
    @ColumnInfo(name = "api_level") val apiLevel: Int,
    @ColumnInfo(name = "security_patch") val securityPatch: String?,
    @ColumnInfo(name = "screen_lock_secure") val screenLockSecure: Boolean?,
    @ColumnInfo(name = "biometric_status") val biometricStatus: String,
    @ColumnInfo(name = "apps_reviewed_count") val appsReviewedCount: Int,
    @ColumnInfo(name = "findings_count") val findingsCount: Int,
    @ColumnInfo(name = "attention_finding_count") val attentionFindingCount: Int,
    @ColumnInfo(name = "special_access_apps_count") val specialAccessAppsCount: Int,
    @ColumnInfo(name = "posture_checks_json") val postureChecksJson: String,
    @ColumnInfo(name = "diff_json") val diffJson: String?
)

@Entity(
    tableName = "app_snapshots",
    foreignKeys = [
        ForeignKey(
            entity = DeviceAuditEntity::class,
            parentColumns = ["id"],
            childColumns = ["audit_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(name = "idx_app_snapshots_audit", value = ["audit_id"]),
        Index(name = "idx_app_snapshots_audit_pkg", value = ["audit_id", "package_name"], unique = true)
    ]
)
data class AppSnapshotEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "audit_id") val auditId: String,
    @ColumnInfo(name = "package_name") val packageName: String,
    @ColumnInfo(name = "app_name") val appName: String,
    @ColumnInfo(name = "version_name") val versionName: String?,
    @ColumnInfo(name = "version_code") val versionCode: Long,
    @ColumnInfo(name = "is_system_app") val isSystemApp: Boolean,
    @ColumnInfo(name = "target_sdk") val targetSdk: Int,
    @ColumnInfo(name = "min_sdk") val minSdk: Int?,
    @ColumnInfo(name = "installed_at_utc_ms") val installedAtUtcMs: Long?,
    @ColumnInfo(name = "updated_at_utc_ms") val updatedAtUtcMs: Long?,
    @ColumnInfo(name = "installer_package") val installerPackage: String?,
    @ColumnInfo(name = "signing_cert_sha256") val signingCertSha256: String?,
    @ColumnInfo(name = "is_debuggable") val isDebuggable: Boolean?,
    @ColumnInfo(name = "special_access_json") val specialAccessJson: String
)

@Entity(
    tableName = "app_permissions",
    foreignKeys = [
        ForeignKey(
            entity = AppSnapshotEntity::class,
            parentColumns = ["id"],
            childColumns = ["app_snapshot_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(name = "idx_app_permissions_snapshot", value = ["app_snapshot_id"]),
        Index(name = "idx_app_permissions_category", value = ["category"])
    ]
)
data class AppPermissionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    @ColumnInfo(name = "app_snapshot_id") val appSnapshotId: String,
    @ColumnInfo(name = "permission_name") val permissionName: String,
    val category: String,
    val requested: Boolean,
    val granted: Boolean?,
    @ColumnInfo(name = "is_sensitive") val isSensitive: Boolean
)
