package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.AuditLogEntity
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.AuditChainStatus
import com.example.sentinel.engine.diagnostics.AuditChainVerification
import com.example.sentinel.engine.diagnostics.AuditHashChain
import com.example.sentinel.engine.diagnostics.AuditLogRecord
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Serialized Room implementation of the tamper-evident local audit_log hash chain.
 *
 * Uses both an in-process [Mutex] and a Room SQLite transaction to guarantee strict
 * sequential previous-hash linking even under concurrent coroutines.
 */
class RoomAuditLogRepository(
    private val database: SentinelDatabase,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider
) : AuditLogRepository {

    private val dao = database.auditLogDao()
    private val appendMutex = Mutex()

    override fun observeRecentAuditRecords(limit: Int): Flow<List<AuditLogRecord>> =
        dao.observeRecent(limit.coerceIn(1, 200)).map { rows -> rows.map { it.toDomain() } }

    override suspend fun append(
        actor: String,
        action: String,
        targetKind: String?,
        targetId: String?,
        details: Map<String, Any?>
    ): AuditLogRecord = withContext(dispatchers.io) {
        appendMutex.withLock {
            database.withTransaction {
                val atUtcMs = clock.nowUtcMs()
                val safeActor = DiagnosticRedactor.sanitizeMessage(actor, 60).ifBlank { "USER" }
                val safeAction = DiagnosticRedactor.sanitizeMessage(action, 80).ifBlank { "UNKNOWN_ACTION" }
                val safeTargetKind = targetKind?.let { DiagnosticRedactor.sanitizeMessage(it, 60) }
                val safeTargetId = targetId?.let { DiagnosticRedactor.sanitizeMessage(it, 120) }
                val canonicalDetailJson = DiagnosticRedactor.sanitizeDetailsMap(details)

                val latest = dao.getLatest()
                val prevHash = latest?.hash ?: AuditHashChain.GENESIS_PREV_HASH
                val hash = AuditHashChain.computeHash(
                    prevHash = prevHash,
                    atUtcMs = atUtcMs,
                    actor = safeActor,
                    action = safeAction,
                    targetKind = safeTargetKind,
                    targetId = safeTargetId,
                    detailJson = canonicalDetailJson
                )

                val entity = AuditLogEntity(
                    id = 0L,
                    atUtcMs = atUtcMs,
                    actor = safeActor,
                    action = safeAction,
                    targetKind = safeTargetKind,
                    targetId = safeTargetId,
                    detailJson = canonicalDetailJson,
                    prevHash = prevHash,
                    hash = hash
                )
                val insertedId = dao.insert(entity)
                entity.copy(id = insertedId).toDomain()
            }
        }
    }

    override suspend fun verifyChain(): AuditChainVerification = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        try {
            val all = dao.getAllAscending().map { it.toDomain() }
            AuditHashChain.verifyOrderedRecords(all, verifiedAtUtcMs = now)
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            AuditChainVerification(
                status = AuditChainStatus.UNAVAILABLE,
                checkedCount = 0,
                verifiedAtUtcMs = now,
                detail = "Could not read local audit_log table (${DiagnosticRedactor.sanitizeExceptionType(t)})."
            )
        }
    }

    private fun AuditLogEntity.toDomain(): AuditLogRecord = AuditLogRecord(
        id = id,
        atUtcMs = atUtcMs,
        actor = actor,
        action = action,
        targetKind = targetKind,
        targetId = targetId,
        detailJson = detailJson,
        prevHash = prevHash,
        hash = hash
    )
}
