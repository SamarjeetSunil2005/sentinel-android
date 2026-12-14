package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Room v5 operational observability tables (OBSERVABILITY_AND_LOGGING spec §3 & §10).
 */
@Entity(
    tableName = "operation_runs",
    indices = [
        Index(value = ["started_at_utc_ms"]),
        Index(value = ["operation_type", "started_at_utc_ms"]),
        Index(value = ["source_module", "started_at_utc_ms"]),
        Index(value = ["status", "started_at_utc_ms"]),
        Index(value = ["trace_id"]),
        Index(value = ["result_ref_kind", "result_ref_id"])
    ]
)
data class OperationRunEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "trace_id") val traceId: String,
    @ColumnInfo(name = "operation_type") val operationType: String,
    @ColumnInfo(name = "source_module") val sourceModule: String,
    val trigger: String,
    @ColumnInfo(name = "subject_kind") val subjectKind: String?,
    @ColumnInfo(name = "subject_id") val subjectId: String?,
    @ColumnInfo(name = "started_at_utc_ms") val startedAtUtcMs: Long,
    @ColumnInfo(name = "finished_at_utc_ms") val finishedAtUtcMs: Long?,
    @ColumnInfo(name = "duration_ms") val durationMs: Long?,
    val status: String,
    @ColumnInfo(name = "summary_code") val summaryCode: String,
    @ColumnInfo(name = "summary_text") val summaryText: String,
    @ColumnInfo(name = "app_version") val appVersion: String,
    @ColumnInfo(name = "engine_version") val engineVersion: String,
    @ColumnInfo(name = "ruleset_version") val rulesetVersion: String?,
    val environment: String,
    @ColumnInfo(name = "checks_run_count") val checksRunCount: Int = 0,
    @ColumnInfo(name = "checks_skipped_count") val checksSkippedCount: Int = 0,
    @ColumnInfo(name = "findings_count") val findingsCount: Int = 0,
    @ColumnInfo(name = "limits_hit_count") val limitsHitCount: Int = 0,
    @ColumnInfo(name = "result_ref_kind") val resultRefKind: String?,
    @ColumnInfo(name = "result_ref_id") val resultRefId: String?,
    @ColumnInfo(name = "logging_completeness") val loggingCompleteness: String = "COMPLETE"
)

@Entity(
    tableName = "operation_steps",
    foreignKeys = [
        ForeignKey(
            entity = OperationRunEntity::class,
            parentColumns = ["id"],
            childColumns = ["operation_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["operation_id", "sequence_no"], unique = true),
        Index(value = ["stage_code"])
    ]
)
data class OperationStepEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "operation_id") val operationId: String,
    @ColumnInfo(name = "sequence_no") val sequenceNo: Int,
    @ColumnInfo(name = "stage_code") val stageCode: String,
    @ColumnInfo(name = "stage_label") val stageLabel: String,
    val status: String,
    @ColumnInfo(name = "started_at_utc_ms") val startedAtUtcMs: Long,
    @ColumnInfo(name = "finished_at_utc_ms") val finishedAtUtcMs: Long?,
    @ColumnInfo(name = "duration_ms") val durationMs: Long?,
    @ColumnInfo(name = "bytes_input") val bytesInput: Long?,
    @ColumnInfo(name = "bytes_output") val bytesOutput: Long?,
    @ColumnInfo(name = "items_processed") val itemsProcessed: Int?,
    @ColumnInfo(name = "items_emitted") val itemsEmitted: Int?,
    @ColumnInfo(name = "skip_reason_code") val skipReasonCode: String?,
    @ColumnInfo(name = "limit_code") val limitCode: String?,
    @ColumnInfo(name = "error_code") val errorCode: String?,
    @ColumnInfo(name = "error_type") val errorType: String?,
    @ColumnInfo(name = "details_json") val detailsJson: String?
)

@Entity(
    tableName = "diagnostic_logs",
    indices = [
        Index(value = ["at_utc_ms"]),
        Index(value = ["level", "at_utc_ms"]),
        Index(value = ["component", "at_utc_ms"]),
        Index(value = ["operation_id"]),
        Index(value = ["trace_id"])
    ]
)
data class DiagnosticLogEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "at_utc_ms") val atUtcMs: Long,
    val level: String,
    val component: String,
    val code: String,
    val message: String,
    @ColumnInfo(name = "operation_id") val operationId: String?,
    @ColumnInfo(name = "trace_id") val traceId: String?,
    @ColumnInfo(name = "exception_type") val exceptionType: String?,
    @ColumnInfo(name = "stack_summary") val stackSummary: String?,
    @ColumnInfo(name = "details_json") val detailsJson: String?
)
