package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Room v7 table `watchlist_entries`.
 * Stores ONLY cryptographic baseline hash + lightweight metadata (NEVER file bytes).
 */
@Entity(
    tableName = "watchlist_entries",
    indices = [
        Index(value = ["baseline_sha256"]),
        Index(value = ["created_at_utc_ms"])
    ]
)
data class WatchlistEntryEntity(
    @PrimaryKey
    @ColumnInfo(name = "id")
    val id: String,
    @ColumnInfo(name = "label")
    val label: String,
    @ColumnInfo(name = "baseline_sha256")
    val baselineSha256: String,
    @ColumnInfo(name = "baseline_size_bytes")
    val baselineSizeBytes: Long,
    @ColumnInfo(name = "detected_type")
    val detectedType: String,
    @ColumnInfo(name = "source_analysis_id")
    val sourceAnalysisId: String?,
    @ColumnInfo(name = "source_uri_string")
    val sourceUriString: String?,
    @ColumnInfo(name = "created_at_utc_ms")
    val createdAtUtcMs: Long,
    @ColumnInfo(name = "last_verified_at_utc_ms")
    val lastVerifiedAtUtcMs: Long?,
    @ColumnInfo(name = "last_outcome")
    val lastOutcome: String
)

/**
 * Room v7 table `watchlist_verifications`.
 * Append-only verification history for a watchlist baseline entry.
 */
@Entity(
    tableName = "watchlist_verifications",
    foreignKeys = [
        ForeignKey(
            entity = WatchlistEntryEntity::class,
            parentColumns = ["id"],
            childColumns = ["entry_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["entry_id", "verified_at_utc_ms"])
    ]
)
data class WatchlistVerificationEntity(
    @PrimaryKey(autoGenerate = true)
    @ColumnInfo(name = "id")
    val id: Long = 0L,
    @ColumnInfo(name = "entry_id")
    val entryId: String,
    @ColumnInfo(name = "verified_at_utc_ms")
    val verifiedAtUtcMs: Long,
    @ColumnInfo(name = "outcome")
    val outcome: String,
    @ColumnInfo(name = "observed_sha256")
    val observedSha256: String?,
    @ColumnInfo(name = "observed_size_bytes")
    val observedSizeBytes: Long?,
    @ColumnInfo(name = "size_delta_bytes")
    val sizeDeltaBytes: Long?,
    @ColumnInfo(name = "failure_reason")
    val failureReason: String?
)
