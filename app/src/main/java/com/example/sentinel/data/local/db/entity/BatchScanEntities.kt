package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "scan_batches",
    indices = [
        Index(value = ["started_at_utc_ms"]),
        Index(value = ["status", "started_at_utc_ms"])
    ]
)
data class ScanBatchEntity(
    @PrimaryKey
    @ColumnInfo(name = "id")
    val id: String,
    @ColumnInfo(name = "started_at_utc_ms")
    val startedAtUtcMs: Long,
    @ColumnInfo(name = "completed_at_utc_ms")
    val completedAtUtcMs: Long?,
    @ColumnInfo(name = "status")
    val status: String,
    @ColumnInfo(name = "total_count")
    val totalCount: Int,
    @ColumnInfo(name = "completed_count")
    val completedCount: Int,
    @ColumnInfo(name = "failed_count")
    val failedCount: Int,
    @ColumnInfo(name = "skipped_count")
    val skippedCount: Int,
    @ColumnInfo(name = "cancelled_count")
    val cancelledCount: Int,
    @ColumnInfo(name = "flagged_count")
    val flaggedCount: Int,
    @ColumnInfo(name = "total_bytes_processed")
    val totalBytesProcessed: Long,
    @ColumnInfo(name = "operation_id")
    val operationId: String?
)

@Entity(
    tableName = "scan_batch_items",
    foreignKeys = [
        ForeignKey(
            entity = ScanBatchEntity::class,
            parentColumns = ["id"],
            childColumns = ["batch_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["batch_id", "sequence_no"], unique = true),
        Index(value = ["analysis_id"])
    ]
)
data class ScanBatchItemEntity(
    @PrimaryKey
    @ColumnInfo(name = "id")
    val id: String,
    @ColumnInfo(name = "batch_id")
    val batchId: String,
    @ColumnInfo(name = "sequence_no")
    val sequenceNo: Int,
    @ColumnInfo(name = "uri_string")
    val uriString: String,
    @ColumnInfo(name = "display_name")
    val displayName: String,
    @ColumnInfo(name = "declared_size_bytes")
    val declaredSizeBytes: Long?,
    @ColumnInfo(name = "status")
    val status: String,
    @ColumnInfo(name = "analysis_id")
    val analysisId: String?,
    @ColumnInfo(name = "verdict")
    val verdict: String?,
    @ColumnInfo(name = "error_code")
    val errorCode: String?,
    @ColumnInfo(name = "error_message")
    val errorMessage: String?,
    @ColumnInfo(name = "started_at_utc_ms")
    val startedAtUtcMs: Long?,
    @ColumnInfo(name = "completed_at_utc_ms")
    val completedAtUtcMs: Long?
)
