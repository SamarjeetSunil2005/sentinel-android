package com.example.sentinel.data.local.db.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.example.sentinel.data.local.db.entity.WatchlistEntryEntity
import com.example.sentinel.data.local.db.entity.WatchlistVerificationEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface WatchlistDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEntry(entry: WatchlistEntryEntity)

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertVerification(verification: WatchlistVerificationEntity): Long

    @Query("SELECT * FROM watchlist_entries ORDER BY COALESCE(last_verified_at_utc_ms, created_at_utc_ms) DESC")
    fun observeAllEntries(): Flow<List<WatchlistEntryEntity>>

    @Query("SELECT * FROM watchlist_verifications ORDER BY verified_at_utc_ms DESC, id DESC LIMIT :limit")
    fun observeRecentVerifications(limit: Int = 500): Flow<List<WatchlistVerificationEntity>>

    @Query("SELECT * FROM watchlist_entries WHERE id = :entryId LIMIT 1")
    suspend fun getEntryById(entryId: String): WatchlistEntryEntity?

    @Query("SELECT * FROM watchlist_entries WHERE baseline_sha256 = :sha256 AND label = :label LIMIT 1")
    suspend fun findBySha256AndLabel(sha256: String, label: String): WatchlistEntryEntity?

    @Query("SELECT * FROM watchlist_verifications WHERE entry_id = :entryId ORDER BY verified_at_utc_ms DESC, id DESC LIMIT :limit")
    suspend fun getVerificationsForEntry(entryId: String, limit: Int = 50): List<WatchlistVerificationEntity>

    @Query(
        """
        UPDATE watchlist_entries
        SET last_verified_at_utc_ms = :verifiedAtUtcMs,
            last_outcome = :outcome,
            source_uri_string = COALESCE(:updatedUriString, source_uri_string)
        WHERE id = :entryId
        """
    )
    suspend fun updateVerificationSummary(
        entryId: String,
        verifiedAtUtcMs: Long,
        outcome: String,
        updatedUriString: String?
    )

    @Query("DELETE FROM watchlist_entries WHERE id = :entryId")
    suspend fun deleteEntryById(entryId: String)

    @Query("SELECT COUNT(*) FROM watchlist_entries")
    suspend fun countEntries(): Int
}
