package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.WatchlistEntryEntity
import com.example.sentinel.data.local.db.entity.WatchlistVerificationEntity
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.WatchlistRepository
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.file.WatchlistComparator
import com.example.sentinel.engine.file.WatchlistEntryRecord
import com.example.sentinel.engine.file.WatchlistOutcome
import com.example.sentinel.engine.file.WatchlistVerificationRecord
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine

class RoomWatchlistRepository(
    private val database: SentinelDatabase,
    private val clock: SentinelClock,
    private val auditLogRepository: AuditLogRepository? = null
) : WatchlistRepository {

    private val dao = database.watchlistDao()

    override fun observeEntries(): Flow<List<WatchlistEntryRecord>> =
        combine(
            dao.observeAllEntries(),
            dao.observeRecentVerifications(limit = 500)
        ) { entries, verifications ->
            val byEntry = verifications.groupBy { it.entryId }
            entries.map { entry ->
                entry.toDomain(
                    verifications = byEntry[entry.id].orEmpty().take(MAX_VERIFICATIONS_PER_ENTRY)
                )
            }
        }

    override suspend fun getEntryById(entryId: String): WatchlistEntryRecord? {
        val entry = dao.getEntryById(entryId) ?: return null
        val verifications = dao.getVerificationsForEntry(entryId, limit = MAX_VERIFICATIONS_PER_ENTRY)
        return entry.toDomain(verifications)
    }

    override suspend fun addBaselineEntry(
        label: String,
        baselineSha256: String,
        baselineSizeBytes: Long,
        detectedType: String,
        sourceAnalysisId: String?,
        sourceUriString: String?
    ): WatchlistEntryRecord {
        val normalizedSha = WatchlistComparator.normalizeSha256(baselineSha256)
        val cleanLabel = label.trim().take(180).ifBlank { "Watched file" }
        val now = clock.nowUtcMs()

        val savedId = database.withTransaction {
            val existing = dao.findBySha256AndLabel(normalizedSha, cleanLabel)
            if (existing != null) {
                if (!sourceUriString.isNullOrBlank() && existing.sourceUriString.isNullOrBlank()) {
                    dao.insertEntry(existing.copy(sourceUriString = sourceUriString))
                }
                existing.id
            } else {
                val id = Ulid.generate()
                dao.insertEntry(
                    WatchlistEntryEntity(
                        id = id,
                        label = cleanLabel,
                        baselineSha256 = normalizedSha,
                        baselineSizeBytes = baselineSizeBytes.coerceAtLeast(0L),
                        detectedType = detectedType.ifBlank { "UNKNOWN" },
                        sourceAnalysisId = sourceAnalysisId,
                        sourceUriString = sourceUriString,
                        createdAtUtcMs = now,
                        lastVerifiedAtUtcMs = null,
                        lastOutcome = WatchlistOutcome.BASELINE_ONLY.name
                    )
                )
                id
            }
        }

        auditLogRepository?.append(
            actor = "USER",
            action = "WATCHLIST_BASELINE_ADDED",
            targetKind = "WATCHLIST_ENTRY",
            targetId = savedId,
            details = mapOf(
                "label" to DiagnosticRedactor.sanitizeText(cleanLabel),
                "baselineSha256Prefix" to normalizedSha.take(12),
                "baselineSizeBytes" to baselineSizeBytes
            )
        )

        return requireNotNull(getEntryById(savedId))
    }

    override suspend fun recordVerification(
        entryId: String,
        verifiedAtUtcMs: Long,
        outcome: WatchlistOutcome,
        observedSha256: String?,
        observedSizeBytes: Long?,
        sizeDeltaBytes: Long?,
        failureReason: String?,
        updatedSourceUriString: String?
    ): WatchlistEntryRecord? {
        val normalizedObserved = observedSha256?.let { WatchlistComparator.normalizeSha256(it) }
        val cleanReason = failureReason?.let { DiagnosticRedactor.sanitizeText(it).take(240) }

        val exists = database.withTransaction {
            if (dao.getEntryById(entryId) == null) {
                false
            } else {
                dao.insertVerification(
                    WatchlistVerificationEntity(
                        entryId = entryId,
                        verifiedAtUtcMs = verifiedAtUtcMs,
                        outcome = outcome.name,
                        observedSha256 = normalizedObserved,
                        observedSizeBytes = observedSizeBytes,
                        sizeDeltaBytes = sizeDeltaBytes,
                        failureReason = cleanReason
                    )
                )
                dao.updateVerificationSummary(
                    entryId = entryId,
                    verifiedAtUtcMs = verifiedAtUtcMs,
                    outcome = outcome.name,
                    updatedUriString = updatedSourceUriString
                )
                true
            }
        }
        if (!exists) return null

        auditLogRepository?.append(
            actor = "USER",
            action = "WATCHLIST_VERIFIED",
            targetKind = "WATCHLIST_ENTRY",
            targetId = entryId,
            details = mapOf(
                "outcome" to outcome.name,
                "sizeDeltaBytes" to (sizeDeltaBytes ?: 0L),
                "hasObservedHash" to (normalizedObserved != null)
            )
        )

        return getEntryById(entryId)
    }

    override suspend fun deleteEntry(entryId: String) {
        dao.deleteEntryById(entryId)
        auditLogRepository?.append(
            actor = "USER",
            action = "WATCHLIST_ENTRY_REMOVED",
            targetKind = "WATCHLIST_ENTRY",
            targetId = entryId,
            details = emptyMap()
        )
    }

    private fun WatchlistEntryEntity.toDomain(
        verifications: List<WatchlistVerificationEntity>
    ): WatchlistEntryRecord = WatchlistEntryRecord(
        id = id,
        label = label,
        baselineSha256 = baselineSha256,
        baselineSizeBytes = baselineSizeBytes,
        detectedType = detectedType,
        sourceAnalysisId = sourceAnalysisId,
        sourceUriString = sourceUriString,
        createdAtUtcMs = createdAtUtcMs,
        lastVerifiedAtUtcMs = lastVerifiedAtUtcMs,
        lastOutcome = WatchlistOutcome.fromStored(lastOutcome),
        recentVerifications = verifications.map { it.toDomain() }
    )

    private fun WatchlistVerificationEntity.toDomain(): WatchlistVerificationRecord =
        WatchlistVerificationRecord(
            id = id,
            entryId = entryId,
            verifiedAtUtcMs = verifiedAtUtcMs,
            outcome = WatchlistOutcome.fromStored(outcome),
            observedSha256 = observedSha256,
            observedSizeBytes = observedSizeBytes,
            sizeDeltaBytes = sizeDeltaBytes,
            failureReason = failureReason
        )

    companion object {
        private const val MAX_VERIFICATIONS_PER_ENTRY = 25
    }
}
