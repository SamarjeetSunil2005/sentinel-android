package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "indicators",
    indices = [
        Index(value = ["type", "value_norm"], unique = true),
        Index(value = ["value_norm"])
    ]
)
data class IndicatorEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val type: String,
    @ColumnInfo(name = "value_norm") val valueNorm: String,
    @ColumnInfo(name = "first_seen_utc_ms") val firstSeenUtcMs: Long,
    @ColumnInfo(name = "last_seen_utc_ms") val lastSeenUtcMs: Long,
    @ColumnInfo(name = "agg_reputation") val aggReputation: String = "UNKNOWN",
    @ColumnInfo(name = "agg_confidence") val aggConfidence: Int = 0
)

@Entity(tableName = "indicator_lists")
data class IndicatorListEntity(
    @PrimaryKey val id: String,
    val name: String,
    val kind: String,
    val classification: String,
    @ColumnInfo(name = "default_action") val defaultAction: String,
    val reliability: Int,
    val enabled: Boolean,
    @ColumnInfo(name = "feed_url") val feedUrl: String?,
    val etag: String?,
    @ColumnInfo(name = "last_fetch_utc_ms") val lastFetchUtcMs: Long?,
    @ColumnInfo(name = "last_success_utc_ms") val lastSuccessUtcMs: Long?,
    @ColumnInfo(name = "entry_count") val entryCount: Int = 0,
    @ColumnInfo(name = "license_status") val licenseStatus: String,
    val attribution: String?,
    @ColumnInfo(name = "api_version") val apiVersion: String?
)

@Entity(
    tableName = "indicator_sources",
    primaryKeys = ["indicator_id", "list_id"],
    foreignKeys = [
        ForeignKey(
            entity = IndicatorEntity::class,
            parentColumns = ["id"],
            childColumns = ["indicator_id"],
            onDelete = ForeignKey.CASCADE
        ),
        ForeignKey(
            entity = IndicatorListEntity::class,
            parentColumns = ["id"],
            childColumns = ["list_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["list_id", "last_seen_utc_ms"]),
        Index(value = ["expires_at_utc_ms"])
    ]
)
data class IndicatorSourceEntity(
    @ColumnInfo(name = "indicator_id") val indicatorId: Long,
    @ColumnInfo(name = "list_id") val listId: String,
    @ColumnInfo(name = "first_seen_utc_ms") val firstSeenUtcMs: Long,
    @ColumnInfo(name = "last_seen_utc_ms") val lastSeenUtcMs: Long,
    val confidence: Int,
    @ColumnInfo(name = "expires_at_utc_ms") val expiresAtUtcMs: Long?,
    @ColumnInfo(name = "tags_json") val tagsJson: String?,
    val reference: String?
)

@Entity(
    tableName = "indicator_occurrences",
    foreignKeys = [
        ForeignKey(
            entity = IndicatorEntity::class,
            parentColumns = ["id"],
            childColumns = ["indicator_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["indicator_id", "observed_at_utc_ms"]),
        Index(value = ["subject_kind", "subject_id"])
    ]
)
data class IndicatorOccurrenceEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    @ColumnInfo(name = "indicator_id") val indicatorId: Long,
    @ColumnInfo(name = "subject_kind") val subjectKind: String,
    @ColumnInfo(name = "subject_id") val subjectId: String,
    val context: String?,
    @ColumnInfo(name = "byte_offset") val byteOffset: Long?,
    @ColumnInfo(name = "observed_at_utc_ms") val observedAtUtcMs: Long
)

@Entity(
    tableName = "correlations",
    foreignKeys = [
        ForeignKey(
            entity = IndicatorEntity::class,
            parentColumns = ["id"],
            childColumns = ["indicator_id"],
            onDelete = ForeignKey.SET_NULL
        )
    ],
    indices = [Index(value = ["indicator_id"])]
)
data class CorrelationEntity(
    @PrimaryKey val id: String,
    val relation: String,
    @ColumnInfo(name = "indicator_id") val indicatorId: Long?,
    val confidence: String,
    @ColumnInfo(name = "basis_json") val basisJson: String,
    @ColumnInfo(name = "created_at_utc_ms") val createdAtUtcMs: Long,
    @ColumnInfo(name = "engine_version") val engineVersion: String
)

/**
 * Audit H-01 reconciled: correlation members strictly reference normalized security_events.
 */
@Entity(
    tableName = "correlation_members",
    primaryKeys = ["correlation_id", "event_id"],
    foreignKeys = [
        ForeignKey(
            entity = CorrelationEntity::class,
            parentColumns = ["id"],
            childColumns = ["correlation_id"],
            onDelete = ForeignKey.CASCADE
        ),
        ForeignKey(
            entity = SecurityEventEntity::class,
            parentColumns = ["id"],
            childColumns = ["event_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [Index(value = ["event_id"])]
)
data class CorrelationMemberEntity(
    @ColumnInfo(name = "correlation_id") val correlationId: String,
    @ColumnInfo(name = "event_id") val eventId: String
)

@Entity(
    tableName = "cases",
    indices = [Index(value = ["status", "updated_at_utc_ms"])]
)
data class CaseEntity(
    @PrimaryKey val id: String,
    val title: String,
    val status: String,
    val severity: String,
    val summary: String?,
    @ColumnInfo(name = "created_at_utc_ms") val createdAtUtcMs: Long,
    @ColumnInfo(name = "updated_at_utc_ms") val updatedAtUtcMs: Long,
    @ColumnInfo(name = "closed_at_utc_ms") val closedAtUtcMs: Long?
)

@Entity(
    tableName = "case_items",
    foreignKeys = [
        ForeignKey(
            entity = CaseEntity::class,
            parentColumns = ["id"],
            childColumns = ["case_id"],
            onDelete = ForeignKey.CASCADE
        )
    ],
    indices = [
        Index(value = ["case_id", "item_kind", "item_id"], unique = true)
    ]
)
data class CaseItemEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    @ColumnInfo(name = "case_id") val caseId: String,
    @ColumnInfo(name = "item_kind") val itemKind: String,
    @ColumnInfo(name = "item_id") val itemId: String,
    @ColumnInfo(name = "added_at_utc_ms") val addedAtUtcMs: Long,
    @ColumnInfo(name = "snapshot_json") val snapshotJson: String
)

@Entity(
    tableName = "case_notes",
    foreignKeys = [
        ForeignKey(
            entity = CaseEntity::class,
            parentColumns = ["id"],
            childColumns = ["case_id"],
            onDelete = ForeignKey.CASCADE
        ),
        ForeignKey(
            entity = CaseNoteEntity::class,
            parentColumns = ["id"],
            childColumns = ["supersedes_note_id"],
            onDelete = ForeignKey.SET_NULL
        )
    ],
    indices = [
        Index(value = ["case_id", "created_at_utc_ms"]),
        Index(value = ["supersedes_note_id"])
    ]
)
data class CaseNoteEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    @ColumnInfo(name = "case_id") val caseId: String,
    val body: String,
    @ColumnInfo(name = "created_at_utc_ms") val createdAtUtcMs: Long,
    @ColumnInfo(name = "supersedes_note_id") val supersedesNoteId: Long? = null
)

@Entity(
    tableName = "user_consents",
    indices = [Index(value = ["scope", "granted_at_utc_ms"])]
)
data class UserConsentEntity(
    @PrimaryKey val id: String,
    val scope: String,
    @ColumnInfo(name = "disclosure_version") val disclosureVersion: Int,
    @ColumnInfo(name = "disclosure_sha256") val disclosureSha256: String,
    @ColumnInfo(name = "granted_at_utc_ms") val grantedAtUtcMs: Long,
    @ColumnInfo(name = "revoked_at_utc_ms") val revokedAtUtcMs: Long? = null
)

@Entity(
    tableName = "audit_log",
    indices = [Index(value = ["at_utc_ms"])]
)
data class AuditLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    @ColumnInfo(name = "at_utc_ms") val atUtcMs: Long,
    val actor: String,
    val action: String,
    @ColumnInfo(name = "target_kind") val targetKind: String?,
    @ColumnInfo(name = "target_id") val targetId: String?,
    @ColumnInfo(name = "detail_json") val detailJson: String?,
    @ColumnInfo(name = "prev_hash") val prevHash: String,
    val hash: String
)
