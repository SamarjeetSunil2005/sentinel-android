package com.example.sentinel.engine.diagnostics

import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.file.StreamingHasher.toLowerHex
import java.security.MessageDigest

/**
 * Pure-Kotlin versioned canonical SHA-256 hash chain for the local audit_log table.
 *
 * Security disclosure:
 * This hash chain is tamper-evident against accidental edits or casual single-row mutation ONLY.
 * It is NOT immutable against a privileged attacker who can rewrite the entire SQLite database.
 */
object AuditHashChain {
    const val CHAIN_VERSION = "v1"
    const val GENESIS_PREV_HASH = "GENESIS_V1"

    fun computeHash(
        prevHash: String,
        atUtcMs: Long,
        actor: String,
        action: String,
        targetKind: String?,
        targetId: String?,
        detailJson: String?
    ): String {
        val canonicalPayload = CanonicalJson.encodeCanonicalObject(
            mapOf(
                "v" to CHAIN_VERSION,
                "prev_hash" to prevHash,
                "at_utc_ms" to atUtcMs,
                "actor" to actor,
                "action" to action,
                "target_kind" to targetKind,
                "target_id" to targetId,
                "detail_json" to (detailJson ?: "{}")
            )
        )
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(canonicalPayload.toByteArray(Charsets.UTF_8))
        return digest.toLowerHex()
    }

    /**
     * Verifies an ordered list of audit rows (ascending by primary key id).
     * Reports EMPTY, VALID, or BROKEN with the first affected record ID.
     */
    fun verifyOrderedRecords(
        records: List<AuditLogRecord>,
        verifiedAtUtcMs: Long
    ): AuditChainVerification {
        if (records.isEmpty()) {
            return AuditChainVerification(
                status = AuditChainStatus.EMPTY,
                checkedCount = 0,
                verifiedAtUtcMs = verifiedAtUtcMs,
                detail = "No local audit records are stored yet."
            )
        }

        var expectedPrevHash = GENESIS_PREV_HASH
        for ((index, row) in records.withIndex()) {
            if (row.prevHash != expectedPrevHash) {
                return AuditChainVerification(
                    status = AuditChainStatus.BROKEN,
                    checkedCount = index + 1,
                    firstBrokenRecordId = row.id,
                    expectedHash = expectedPrevHash,
                    actualHash = row.prevHash,
                    verifiedAtUtcMs = verifiedAtUtcMs,
                    detail = "Previous-hash link mismatch at audit record #${row.id}."
                )
            }
            val recomputed = computeHash(
                prevHash = row.prevHash,
                atUtcMs = row.atUtcMs,
                actor = row.actor,
                action = row.action,
                targetKind = row.targetKind,
                targetId = row.targetId,
                detailJson = row.detailJson
            )
            if (recomputed != row.hash) {
                return AuditChainVerification(
                    status = AuditChainStatus.BROKEN,
                    checkedCount = index + 1,
                    firstBrokenRecordId = row.id,
                    expectedHash = recomputed,
                    actualHash = row.hash,
                    verifiedAtUtcMs = verifiedAtUtcMs,
                    detail = "Hash verification mismatch at audit record #${row.id}."
                )
            }
            expectedPrevHash = row.hash
        }

        return AuditChainVerification(
            status = AuditChainStatus.VALID,
            checkedCount = records.size,
            verifiedAtUtcMs = verifiedAtUtcMs,
            detail = "Verified ${records.size} local audit record(s) in continuous SHA-256 hash chain."
        )
    }
}
