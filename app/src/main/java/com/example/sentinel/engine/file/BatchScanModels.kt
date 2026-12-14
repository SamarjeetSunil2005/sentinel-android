package com.example.sentinel.engine.file

import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.model.Verdict

enum class BatchScanStatus(val displayLabel: String) {
    RUNNING("Running"),
    COMPLETED("Completed"),
    PARTIAL("Partial"),
    FAILED("Failed"),
    CANCELLED("Cancelled"),
    INTERRUPTED("Interrupted");

    val isTerminal: Boolean
        get() = this != RUNNING
}

enum class BatchItemStatus(val displayLabel: String) {
    QUEUED("Queued"),
    SCANNING("Scanning"),
    COMPLETED("Completed"),
    PARTIAL("Partial"),
    FAILED("Failed"),
    CANCELLED("Cancelled"),
    SKIPPED("Skipped"),
    INTERRUPTED("Interrupted");

    val isTerminal: Boolean
        get() = this != QUEUED && this != SCANNING

    val isRetryable: Boolean
        get() = this == FAILED || this == CANCELLED || this == INTERRUPTED
}

enum class BatchExclusionReason(val plainMessage: String) {
    DUPLICATE_URI("Already selected in this batch."),
    MAX_FILES_EXCEEDED("Exceeds the 20-file limit per batch."),
    PER_FILE_SIZE_EXCEEDED("Exceeds your per-file size limit."),
    TOTAL_BATCH_BYTES_EXCEEDED("Exceeds the 250 MiB total batch size limit.")
}

data class BatchCandidateInput(
    val uriString: String,
    val displayName: String,
    val declaredSizeBytes: Long?,
    val mimeType: String?
)

data class BatchReviewItem(
    val candidate: BatchCandidateInput,
    val included: Boolean,
    val exclusionReason: BatchExclusionReason? = null
)

data class BatchPlan(
    val items: List<BatchReviewItem>,
    val includedCount: Int,
    val excludedCount: Int,
    val estimatedIncludedBytes: Long,
    val unknownSizeCount: Int,
    val maxFilesCap: Int,
    val maxTotalBytesCap: Long,
    val maxSingleFileBytesCap: Long
) {
    val includedCandidates: List<BatchCandidateInput>
        get() = items.filter { it.included }.map { it.candidate }
}

data class BatchScanItemRecord(
    val id: String,
    val batchId: String,
    val sequenceNo: Int,
    val uriString: String,
    val displayName: String,
    val declaredSizeBytes: Long?,
    val status: BatchItemStatus,
    val analysisId: String? = null,
    val verdict: Verdict? = null,
    val errorCode: String? = null,
    val errorMessage: String? = null,
    val startedAtUtcMs: Long? = null,
    val completedAtUtcMs: Long? = null
)

data class BatchScanRecord(
    val id: String,
    val startedAtUtcMs: Long,
    val completedAtUtcMs: Long?,
    val status: BatchScanStatus,
    val totalCount: Int,
    val completedCount: Int,
    val failedCount: Int,
    val skippedCount: Int,
    val cancelledCount: Int,
    val flaggedCount: Int,
    val totalBytesProcessed: Long,
    val operationId: String?,
    val items: List<BatchScanItemRecord> = emptyList()
) {
    val processedCount: Int
        get() = items.count { it.status.isTerminal }

    val retryableCount: Int
        get() = items.count { it.status.isRetryable }
}

/**
 * Pure-Kotlin policy enforcing explicit batch scan bounds and truthful terminal statuses.
 */
object BatchScanPolicy {
    const val MAX_BATCH_FILES = 20
    const val MAX_BATCH_TOTAL_BYTES = 250L * 1024L * 1024L // 250 MiB

    fun evaluateSelection(
        candidates: List<BatchCandidateInput>,
        importCapMiB: Int
    ): BatchPlan {
        val singleFileCap = ResourceBudget.forImportCapMiB(importCapMiB).maxImportBytes
        val seenUris = mutableSetOf<String>()
        var includedCount = 0
        var excludedCount = 0
        var cumulativeBytes = 0L
        var unknownSizeCount = 0
        val reviewed = mutableListOf<BatchReviewItem>()

        for (candidate in candidates) {
            val size = candidate.declaredSizeBytes
            val exclusion: BatchExclusionReason? = when {
                !seenUris.add(candidate.uriString) -> BatchExclusionReason.DUPLICATE_URI
                includedCount >= MAX_BATCH_FILES -> BatchExclusionReason.MAX_FILES_EXCEEDED
                size != null && size > singleFileCap -> BatchExclusionReason.PER_FILE_SIZE_EXCEEDED
                size != null && (cumulativeBytes + size) > MAX_BATCH_TOTAL_BYTES ->
                    BatchExclusionReason.TOTAL_BATCH_BYTES_EXCEEDED
                else -> null
            }

            if (exclusion == null) {
                includedCount++
                if (size != null && size > 0L) {
                    cumulativeBytes += size
                } else if (size == null) {
                    unknownSizeCount++
                }
                reviewed += BatchReviewItem(candidate = candidate, included = true, exclusionReason = null)
            } else {
                excludedCount++
                reviewed += BatchReviewItem(candidate = candidate, included = false, exclusionReason = exclusion)
            }
        }

        return BatchPlan(
            items = reviewed,
            includedCount = includedCount,
            excludedCount = excludedCount,
            estimatedIncludedBytes = cumulativeBytes,
            unknownSizeCount = unknownSizeCount,
            maxFilesCap = MAX_BATCH_FILES,
            maxTotalBytesCap = MAX_BATCH_TOTAL_BYTES,
            maxSingleFileBytesCap = singleFileCap
        )
    }

    fun computeFinalBatchStatus(
        itemStatuses: List<BatchItemStatus>,
        cancelledRemaining: Boolean
    ): BatchScanStatus {
        if (itemStatuses.isEmpty()) return BatchScanStatus.COMPLETED
        if (itemStatuses.any { it == BatchItemStatus.INTERRUPTED }) {
            return BatchScanStatus.INTERRUPTED
        }
        val completed = itemStatuses.count { it == BatchItemStatus.COMPLETED }
        val partial = itemStatuses.count { it == BatchItemStatus.PARTIAL }
        val failed = itemStatuses.count { it == BatchItemStatus.FAILED }
        val cancelled = itemStatuses.count { it == BatchItemStatus.CANCELLED }
        val skipped = itemStatuses.count { it == BatchItemStatus.SKIPPED }
        val succeededAny = completed + partial > 0

        if (cancelledRemaining) {
            return if (succeededAny) BatchScanStatus.PARTIAL else BatchScanStatus.CANCELLED
        }
        return when {
            completed == itemStatuses.size -> BatchScanStatus.COMPLETED
            failed == itemStatuses.size -> BatchScanStatus.FAILED
            cancelled + skipped == itemStatuses.size && cancelled > 0 -> BatchScanStatus.CANCELLED
            succeededAny -> BatchScanStatus.PARTIAL
            failed > 0 -> BatchScanStatus.FAILED
            else -> BatchScanStatus.PARTIAL
        }
    }
}
