package com.example.sentinel.engine.file

/**
 * Pure-Kotlin domain models and comparison engine for the File Integrity Watchlist (F3).
 *
 * Scope boundary:
 * - Watchlist is an explicit, manual re-verification tool (never background monitoring).
 * - Stores ONLY cryptographic SHA-256 baseline + metadata — never raw file bytes.
 * - A hash change proves the bytes changed; it does NOT prove malware.
 */
enum class WatchlistOutcome(val displayLabel: String) {
    BASELINE_ONLY("Baseline saved"),
    UNCHANGED("Unchanged"),
    CHANGED("Changed"),
    UNABLE_TO_COMPARE("Unable to compare");

    companion object {
        fun fromStored(raw: String?): WatchlistOutcome =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: BASELINE_ONLY
    }
}

data class WatchlistHashObservation(
    val sha256: String,
    val sizeBytes: Long,
    val displayName: String? = null,
    val detectedType: FileType = FileType.UNKNOWN_BINARY
)

data class WatchlistVerificationRecord(
    val id: Long,
    val entryId: String,
    val verifiedAtUtcMs: Long,
    val outcome: WatchlistOutcome,
    val observedSha256: String? = null,
    val observedSizeBytes: Long? = null,
    val sizeDeltaBytes: Long? = null,
    val failureReason: String? = null
)

data class WatchlistEntryRecord(
    val id: String,
    val label: String,
    val baselineSha256: String,
    val baselineSizeBytes: Long,
    val detectedType: String,
    val sourceAnalysisId: String? = null,
    val sourceUriString: String? = null,
    val createdAtUtcMs: Long,
    val lastVerifiedAtUtcMs: Long? = null,
    val lastOutcome: WatchlistOutcome = WatchlistOutcome.BASELINE_ONLY,
    val recentVerifications: List<WatchlistVerificationRecord> = emptyList()
)

data class WatchlistComparisonResult(
    val outcome: WatchlistOutcome,
    val hashesMatch: Boolean,
    val normalizedBaselineSha256: String,
    val normalizedObservedSha256: String,
    val sizeDeltaBytes: Long
)

object WatchlistComparator {
    fun normalizeSha256(raw: String): String = raw.trim().lowercase()

    fun compare(
        baselineSha256: String,
        baselineSizeBytes: Long,
        observedSha256: String,
        observedSizeBytes: Long
    ): WatchlistComparisonResult {
        val normBaseline = normalizeSha256(baselineSha256)
        val normObserved = normalizeSha256(observedSha256)
        val matches = normBaseline.isNotEmpty() && normBaseline == normObserved
        return WatchlistComparisonResult(
            outcome = if (matches) WatchlistOutcome.UNCHANGED else WatchlistOutcome.CHANGED,
            hashesMatch = matches,
            normalizedBaselineSha256 = normBaseline,
            normalizedObservedSha256 = normObserved,
            sizeDeltaBytes = observedSizeBytes - baselineSizeBytes
        )
    }

    fun formatSizeDelta(deltaBytes: Long): String = when {
        deltaBytes == 0L -> "No size change (0 B)"
        deltaBytes > 0L -> "+$deltaBytes B larger than baseline"
        else -> "$deltaBytes B smaller than baseline"
    }
}
