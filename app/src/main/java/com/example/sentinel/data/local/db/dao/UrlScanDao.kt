package com.example.sentinel.data.local.db.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.example.sentinel.data.local.db.entity.UrlScanEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface UrlScanDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertScan(entity: UrlScanEntity)

    @Query("SELECT * FROM url_scans ORDER BY scanned_at_utc_ms DESC LIMIT :limit")
    fun observeRecentScans(limit: Int): Flow<List<UrlScanEntity>>

    @Query("SELECT COUNT(*) FROM url_scans")
    fun observeScanCount(): Flow<Int>

    @Query(
        """
        SELECT scanned_at_utc_ms
        FROM url_scans
        WHERE scanned_at_utc_ms >= :sinceUtcMs
          AND scanned_at_utc_ms < :untilExclusiveUtcMs
        """
    )
    fun observeScanTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>>

    @Query("DELETE FROM url_scans WHERE id = :scanId")
    suspend fun deleteById(scanId: String)

    @Query("DELETE FROM url_scans")
    suspend fun deleteAll()
}
