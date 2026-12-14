package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "file_samples",
    indices = [
        Index(value = ["sha256"], unique = true),
        Index(value = ["stored_until_utc_ms"])
    ]
)
data class FileSampleEntity(
    @PrimaryKey val id: String,
    val sha256: String,
    val sha1: String,
    val md5: String,
    @ColumnInfo(name = "size_bytes") val sizeBytes: Long,
    @ColumnInfo(name = "detected_type") val detectedType: String,
    @ColumnInfo(name = "signature_label") val signatureLabel: String,
    @ColumnInfo(name = "magic_hex_preview") val magicHexPreview: String,
    @ColumnInfo(name = "detection_confidence") val detectionConfidence: String,
    @ColumnInfo(name = "declared_mime") val declaredMime: String?,
    @ColumnInfo(name = "first_original_name") val firstOriginalName: String?,
    val origin: String,
    @ColumnInfo(name = "imported_at_utc_ms") val importedAtUtcMs: Long,
    @ColumnInfo(name = "stored_path") val storedPath: String?,
    @ColumnInfo(name = "stored_until_utc_ms") val storedUntilUtcMs: Long?,
    val pinned: Boolean = false
)

@Entity(
    tableName = "file_analyses",
    foreignKeys = [
        ForeignKey(
            entity = FileSampleEntity::class,
            parentColumns = ["id"],
            childColumns = ["sample_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["sample_id", "started_at_utc_ms"])
    ]
)
data class FileAnalysisEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "sample_id") val sampleId: String,
    @ColumnInfo(name = "started_at_utc_ms") val startedAtUtcMs: Long,
    @ColumnInfo(name = "completed_at_utc_ms") val completedAtUtcMs: Long?,
    val status: String,
    val verdict: String,
    @ColumnInfo(name = "isolation_mode") val isolationMode: String,
    @ColumnInfo(name = "engine_version") val engineVersion: String,
    @ColumnInfo(name = "ruleset_version") val rulesetVersion: String,
    @ColumnInfo(name = "checks_run_joined") val checksRunJoined: String,
    @ColumnInfo(name = "checks_not_run_joined") val checksNotRunJoined: String,
    @ColumnInfo(name = "limits_hit_json") val limitsHitJson: String,
    @ColumnInfo(name = "stage_timings_json") val stageTimingsJson: String,
    @ColumnInfo(name = "report_json") val reportJson: String
)

@Entity(
    tableName = "findings",
    indices = [
        Index(value = ["subject_kind", "subject_id"]),
        Index(value = ["finding_code", "created_at_utc_ms"]),
        Index(value = ["module", "severity", "created_at_utc_ms"])
    ]
)
data class FindingEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "finding_code") val findingCode: String,
    @ColumnInfo(name = "catalog_version") val catalogVersion: Int,
    val module: String,
    @ColumnInfo(name = "subject_kind") val subjectKind: String,
    @ColumnInfo(name = "subject_id") val subjectId: String,
    val category: String,
    @ColumnInfo(name = "evidence_class") val evidenceClass: String,
    val title: String,
    val explanation: String,
    val severity: String,
    val confidence: String,
    @ColumnInfo(name = "params_json") val paramsJson: String,
    @ColumnInfo(name = "evidence_json") val evidenceJson: String,
    @ColumnInfo(name = "rule_id") val ruleId: String?,
    @ColumnInfo(name = "engine_version") val engineVersion: String,
    @ColumnInfo(name = "created_at_utc_ms") val createdAtUtcMs: Long
)

@Entity(
    tableName = "security_events",
    indices = [
        Index(value = ["occurred_at_utc_ms"]),
        Index(value = ["alert_state", "severity", "occurred_at_utc_ms"]),
        Index(value = ["entity_kind", "entity_ref"]),
        Index(value = ["dedupe_key"], unique = true)
    ]
)
data class SecurityEventEntity(
    @PrimaryKey val id: String,
    val type: String,
    @ColumnInfo(name = "source_module") val sourceModule: String,
    @ColumnInfo(name = "occurred_at_utc_ms") val occurredAtUtcMs: Long,
    @ColumnInfo(name = "last_occurred_at_utc_ms") val lastOccurredAtUtcMs: Long,
    @ColumnInfo(name = "recorded_at_utc_ms") val recordedAtUtcMs: Long,
    @ColumnInfo(name = "occurrence_count") val occurrenceCount: Int = 1,
    val severity: String,
    val confidence: String,
    val summary: String,
    @ColumnInfo(name = "summary_params_json") val summaryParamsJson: String,
    @ColumnInfo(name = "entity_kind") val entityKind: String,
    @ColumnInfo(name = "entity_ref") val entityRef: String,
    @ColumnInfo(name = "provenance_json") val provenanceJson: String,
    val mode: String,
    @ColumnInfo(name = "alert_state") val alertState: String = "NONE",
    @ColumnInfo(name = "alert_updated_at_utc_ms") val alertUpdatedAtUtcMs: Long? = null,
    @ColumnInfo(name = "dedupe_key") val dedupeKey: String? = null
)

@Entity(
    tableName = "event_evidence",
    foreignKeys = [
        ForeignKey(
            entity = SecurityEventEntity::class,
            parentColumns = ["id"],
            childColumns = ["event_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["event_id", "ref_kind", "ref_id"], unique = true),
        Index(value = ["ref_kind", "ref_id"])
    ]
)
data class EventEvidenceEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    @ColumnInfo(name = "event_id") val eventId: String,
    @ColumnInfo(name = "ref_kind") val refKind: String,
    @ColumnInfo(name = "ref_id") val refId: String,
    val role: String
)
