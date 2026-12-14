package com.example.sentinel.data.local.db.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.example.sentinel.data.local.db.entity.AppPermissionEntity
import com.example.sentinel.data.local.db.entity.AppSnapshotEntity
import com.example.sentinel.data.local.db.entity.DeviceAuditEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface DeviceAuditDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAudit(audit: DeviceAuditEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAppSnapshots(snapshots: List<AppSnapshotEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAppPermissions(permissions: List<AppPermissionEntity>)

    @Query("SELECT * FROM device_audits ORDER BY completed_at_utc_ms DESC LIMIT 1")
    fun observeLatestAudit(): Flow<DeviceAuditEntity?>

    @Query("SELECT * FROM device_audits ORDER BY completed_at_utc_ms DESC LIMIT 1")
    suspend fun getLatestAudit(): DeviceAuditEntity?

    @Query("SELECT * FROM device_audits ORDER BY completed_at_utc_ms DESC LIMIT :limit")
    fun observeAuditHistory(limit: Int): Flow<List<DeviceAuditEntity>>

    @Query("SELECT * FROM device_audits WHERE id = :auditId LIMIT 1")
    fun observeAuditById(auditId: String): Flow<DeviceAuditEntity?>

    @Query(
        """
        SELECT * FROM device_audits
        WHERE completed_at_utc_ms < :beforeCompletedAtUtcMs
        ORDER BY completed_at_utc_ms DESC
        LIMIT 1
        """
    )
    fun observePreviousAudit(beforeCompletedAtUtcMs: Long): Flow<DeviceAuditEntity?>

    @Query("SELECT COUNT(*) FROM device_audits")
    fun observeAuditCount(): Flow<Int>

    @Query(
        """
        SELECT completed_at_utc_ms
        FROM device_audits
        WHERE completed_at_utc_ms >= :sinceUtcMs
          AND completed_at_utc_ms < :untilExclusiveUtcMs
        """
    )
    fun observeAuditTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>>

    @Query("SELECT * FROM app_snapshots WHERE audit_id = :auditId ORDER BY is_system_app ASC, app_name COLLATE NOCASE ASC")
    suspend fun getAppSnapshotsForAudit(auditId: String): List<AppSnapshotEntity>

    @Query(
        """
        SELECT p.* FROM app_permissions p
        INNER JOIN app_snapshots s ON p.app_snapshot_id = s.id
        WHERE s.audit_id = :auditId
        """
    )
    suspend fun getPermissionsForAudit(auditId: String): List<AppPermissionEntity>

    @Query("SELECT id FROM device_audits ORDER BY completed_at_utc_ms DESC")
    suspend fun getAllAuditIdsNewestFirst(): List<String>

    @Query("DELETE FROM device_audits WHERE id IN (:auditIds)")
    suspend fun deleteAuditsByIds(auditIds: List<String>)
}
