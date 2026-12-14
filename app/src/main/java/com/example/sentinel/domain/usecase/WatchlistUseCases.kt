package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.repository.WatchlistRepository
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.file.WatchlistComparator
import com.example.sentinel.engine.file.WatchlistEntryRecord
import com.example.sentinel.engine.file.WatchlistOutcome
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext

/**
 * Adds a file integrity baseline to the Watchlist — either reusing an already-analyzed
 * FileSleuth sample or streaming SHA-256 directly from a user-selected SAF URI without
 * copying any file bytes to disk.
 */
class AddToWatchlistUseCase(
    private val watchlistRepository: WatchlistRepository,
    private val sampleStore: SampleQuarantineStore,
    private val settingsRepository: SettingsRepository,
    private val dispatchers: DispatcherProvider
) {
    suspend fun addFromAnalysis(record: FileAnalysisRecord): Outcome<WatchlistEntryRecord> =
        withContext(dispatchers.io) {
            val entry = watchlistRepository.addBaselineEntry(
                label = record.sample.firstOriginalName ?: "Analyzed file",
                baselineSha256 = record.sample.sha256,
                baselineSizeBytes = record.sample.sizeBytes,
                detectedType = record.sample.detectedType.name,
                sourceAnalysisId = record.id,
                sourceUriString = null
            )
            Outcome.Success(entry)
        }

    suspend fun addFromUri(uriString: String): Outcome<WatchlistEntryRecord> =
        withContext(dispatchers.io) {
            val settings = settingsRepository.settings.first()
            val maxBytes = settings.importCapMiB.toLong() * ResourceBudget.ONE_MIB
            when (val hashed = sampleStore.computeFileHashFromUri(uriString, maxBytes)) {
                is Outcome.Failure -> Outcome.Failure(hashed.error)
                is Outcome.Success -> {
                    val obs = hashed.value
                    val entry = watchlistRepository.addBaselineEntry(
                        label = obs.displayName ?: "Selected file",
                        baselineSha256 = obs.sha256,
                        baselineSizeBytes = obs.sizeBytes,
                        detectedType = obs.detectedType.name,
                        sourceAnalysisId = null,
                        sourceUriString = uriString
                    )
                    Outcome.Success(entry)
                }
            }
        }
}

/**
 * Performs an explicit, on-demand SHA-256 integrity verification against a saved watchlist baseline.
 *
 * Guarantees:
 * - Never copies raw file bytes into quarantine or Room.
 * - Cancellation propagates cleanly (`CancellationException`) and NEVER writes a false verdict.
 * - Unreadable or revoked SAF URIs record `UNABLE_TO_COMPARE` with a plain-language reason.
 */
class VerifyWatchlistEntryUseCase(
    private val watchlistRepository: WatchlistRepository,
    private val sampleStore: SampleQuarantineStore,
    private val settingsRepository: SettingsRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    suspend operator fun invoke(
        entryId: String,
        sourceUriOverride: String? = null
    ): Outcome<WatchlistEntryRecord> = withContext(dispatchers.io) {
        val entry = watchlistRepository.getEntryById(entryId)
            ?: return@withContext Outcome.Failure(DomainError.NotFound("Watchlist entry not found."))

        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.WATCHLIST_VERIFY,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "WATCHLIST_ENTRY",
            subjectId = entry.id,
            summaryCode = "WATCHLIST_VERIFY_STARTED",
            summaryText = "Verifying SHA-256 integrity for ${entry.label}."
        )

        val targetUri = sourceUriOverride?.takeIf { it.isNotBlank() } ?: entry.sourceUriString
        if (targetUri.isNullOrBlank()) {
            val reason = "No readable file link saved. Pick the file to compare against the baseline SHA-256."
            val updated = watchlistRepository.recordVerification(
                entryId = entry.id,
                verifiedAtUtcMs = clock.nowUtcMs(),
                outcome = WatchlistOutcome.UNABLE_TO_COMPARE,
                failureReason = reason
            )
            operationRecorder.completeOperation(
                handle = opHandle,
                summaryCode = "WATCHLIST_UNABLE_TO_COMPARE",
                summaryText = reason,
                checksRunCount = 1,
                findingsCount = 0,
                resultRefKind = "WATCHLIST_ENTRY",
                resultRefId = entry.id
            )
            return@withContext if (updated != null) {
                Outcome.Success(updated)
            } else {
                Outcome.Failure(DomainError.NotFound("Watchlist entry was deleted."))
            }
        }

        val settings = settingsRepository.settings.first()
        val maxBytes = settings.importCapMiB.toLong() * ResourceBudget.ONE_MIB
        val hashStep = operationRecorder.startStep(
            handle = opHandle,
            stageCode = "WATCHLIST_STREAM_SHA256",
            stageLabel = "Stream SHA-256 from selected file"
        )

        val hashOutcome = try {
            sampleStore.computeFileHashFromUri(targetUri, maxBytes)
        } catch (ce: CancellationException) {
            operationRecorder.completeStep(
                step = hashStep,
                status = StepStatus.CANCELLED,
                details = mapOf("reason" to "Verification cancelled by user.")
            )
            operationRecorder.cancelOperation(
                handle = opHandle,
                summaryText = "Watchlist verification cancelled before hashing completed."
            )
            // Never persist a false UNCHANGED/CHANGED verdict on cancellation
            throw ce
        }

        val verifiedAt = clock.nowUtcMs()
        when (hashOutcome) {
            is Outcome.Failure -> {
                val reason = when (val err = hashOutcome.error) {
                    is DomainError.UnreadableSource -> if (err.isPermissionDenied) {
                        "File permission expired or was revoked. Pick the file again to compare."
                    } else {
                        err.detail
                    }
                    is DomainError.ImportSizeExceeded ->
                        "Selected file exceeds the ${err.limitMiB} MiB safety limit."
                    is DomainError.StorageUnavailable -> err.detail
                    is DomainError.Cancelled -> {
                        operationRecorder.completeStep(
                            step = hashStep,
                            status = StepStatus.CANCELLED,
                            details = mapOf("reason" to "Verification cancelled.")
                        )
                        operationRecorder.cancelOperation(
                            handle = opHandle,
                            summaryText = "Watchlist verification cancelled."
                        )
                        throw CancellationException("Watchlist verification cancelled")
                    }
                    else -> err.userMessage
                }

                operationRecorder.completeStep(
                    step = hashStep,
                    status = StepStatus.FAILED,
                    details = mapOf(
                        "errorCode" to (hashOutcome.error::class.simpleName ?: "ERROR"),
                        "reason" to reason
                    )
                )
                val updated = watchlistRepository.recordVerification(
                    entryId = entry.id,
                    verifiedAtUtcMs = verifiedAt,
                    outcome = WatchlistOutcome.UNABLE_TO_COMPARE,
                    failureReason = reason
                )
                operationRecorder.completeOperation(
                    handle = opHandle,
                    summaryCode = "WATCHLIST_UNABLE_TO_COMPARE",
                    summaryText = reason,
                    checksRunCount = 1,
                    findingsCount = 0,
                    resultRefKind = "WATCHLIST_ENTRY",
                    resultRefId = entry.id
                )
                if (updated != null) Outcome.Success(updated)
                else Outcome.Failure(DomainError.NotFound("Watchlist entry not found."))
            }

            is Outcome.Success -> {
                val observed = hashOutcome.value
                operationRecorder.completeStep(
                    step = hashStep,
                    status = StepStatus.SUCCESS,
                    bytesInput = observed.sizeBytes,
                    details = mapOf("sha256Prefix" to observed.sha256.take(12))
                )

                val compareStep = operationRecorder.startStep(
                    handle = opHandle,
                    stageCode = "WATCHLIST_SHA256_COMPARE",
                    stageLabel = "Compare SHA-256 against saved baseline"
                )
                val comparison = WatchlistComparator.compare(
                    baselineSha256 = entry.baselineSha256,
                    baselineSizeBytes = entry.baselineSizeBytes,
                    observedSha256 = observed.sha256,
                    observedSizeBytes = observed.sizeBytes
                )
                operationRecorder.completeStep(
                    step = compareStep,
                    status = StepStatus.SUCCESS,
                    details = mapOf(
                        "outcome" to comparison.outcome.name,
                        "hashesMatch" to comparison.hashesMatch,
                        "sizeDeltaBytes" to comparison.sizeDeltaBytes
                    )
                )

                val updated = watchlistRepository.recordVerification(
                    entryId = entry.id,
                    verifiedAtUtcMs = verifiedAt,
                    outcome = comparison.outcome,
                    observedSha256 = comparison.normalizedObservedSha256,
                    observedSizeBytes = observed.sizeBytes,
                    sizeDeltaBytes = comparison.sizeDeltaBytes,
                    failureReason = null,
                    updatedSourceUriString = sourceUriOverride?.takeIf { it.isNotBlank() }
                )

                val summaryText = when (comparison.outcome) {
                    WatchlistOutcome.UNCHANGED ->
                        "SHA-256 matches the saved baseline (${observed.sizeBytes} bytes)."
                    WatchlistOutcome.CHANGED ->
                        "File bytes changed compared with the saved baseline (${WatchlistComparator.formatSizeDelta(comparison.sizeDeltaBytes)})."
                    else -> "Verification recorded."
                }
                operationRecorder.completeOperation(
                    handle = opHandle,
                    summaryCode = "WATCHLIST_${comparison.outcome.name}",
                    summaryText = summaryText,
                    checksRunCount = 2,
                    findingsCount = if (comparison.outcome == WatchlistOutcome.CHANGED) 1 else 0,
                    resultRefKind = "WATCHLIST_ENTRY",
                    resultRefId = entry.id
                )

                if (updated != null) Outcome.Success(updated)
                else Outcome.Failure(DomainError.NotFound("Watchlist entry not found."))
            }
        }
    }
}
