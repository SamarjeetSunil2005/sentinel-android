package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.BatchScanRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.file.BatchCandidateInput
import com.example.sentinel.engine.file.BatchItemStatus
import com.example.sentinel.engine.file.BatchPlan
import com.example.sentinel.engine.file.BatchScanItemRecord
import com.example.sentinel.engine.file.BatchScanPolicy
import com.example.sentinel.engine.file.BatchScanRecord
import com.example.sentinel.engine.file.BatchScanStatus
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.Collections
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Thread-safe controller allowing the UI to cancel the currently scanning file, skip a specific
 * queued file, or cancel all remaining items without aborting already-completed results.
 */
class BatchExecutionController {
    private val cancelRemainingFlag = AtomicBoolean(false)
    private val skippedItemIds: MutableSet<String> = Collections.synchronizedSet(mutableSetOf())
    private val currentItemJob = AtomicReference<Job?>(null)
    private val currentItemCancelledByUser = AtomicBoolean(false)

    fun skipQueuedItem(itemId: String) {
        skippedItemIds.add(itemId)
    }

    fun isSkipped(itemId: String): Boolean = skippedItemIds.contains(itemId)

    fun cancelCurrentItem() {
        currentItemCancelledByUser.set(true)
        currentItemJob.get()?.cancel()
    }

    fun cancelRemaining() {
        cancelRemainingFlag.set(true)
        currentItemCancelledByUser.set(true)
        currentItemJob.get()?.cancel()
    }

    fun isCancelRemainingRequested(): Boolean = cancelRemainingFlag.get()

    internal fun attachCurrentJob(job: Job?) {
        currentItemCancelledByUser.set(false)
        currentItemJob.set(job)
    }

    internal fun wasCurrentItemCancelledByUser(): Boolean = currentItemCancelledByUser.get()
}

class PrepareBatchPlanUseCase(
    private val sampleStore: SampleQuarantineStore,
    private val settingsRepository: SettingsRepository,
    private val dispatchers: DispatcherProvider
) {
    suspend operator fun invoke(uriStrings: List<String>): BatchPlan = withContext(dispatchers.io) {
        val settings = settingsRepository.settings.first()
        val candidates = uriStrings.map { uri ->
            sampleStore.inspectUriMetadata(uri)
        }
        BatchScanPolicy.evaluateSelection(
            candidates = candidates,
            importCapMiB = settings.importCapMiB
        )
    }
}

/**
 * Executes a sequential (`concurrency = 1`) batch file scan reusing [ImportAndAnalyzeFileUseCase].
 *
 * Architectural guarantees:
 * - Never executes files in parallel so RAM, I/O, and streaming hash budgets remain bounded.
 * - Persists batch and per-item state transitions to Room on every step so process death leaves
 *   honest persisted progress recovered as [BatchScanStatus.INTERRUPTED] on next startup.
 * - Records a parent [OperationType.BATCH_FILE_SCAN] operation with per-item steps while each
 *   analyzed file also records its own child [OperationType.FILE_ANALYSIS] operation.
 */
class RunBatchFileScanUseCase(
    private val importAndAnalyzeFile: ImportAndAnalyzeFileUseCase,
    private val batchRepository: BatchScanRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {

    suspend fun runNewBatch(
        candidates: List<BatchCandidateInput>,
        controller: BatchExecutionController,
        onBatchCreated: (String) -> Unit = {},
        onItemProgress: (itemId: String, progress: ImportProgress) -> Unit = { _, _ -> }
    ): Outcome<BatchScanRecord> = withContext(dispatchers.io) {
        if (candidates.isEmpty()) {
            return@withContext Outcome.Failure(
                DomainError.UnreadableSource("No eligible files were selected for batch checking.")
            )
        }

        val now = clock.nowUtcMs()
        val batchId = Ulid.generate(now)
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.BATCH_FILE_SCAN,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "SCAN_BATCH",
            subjectId = batchId,
            summaryCode = "BATCH_SCAN_STARTED",
            summaryText = "Batch file scan started for ${candidates.size} file(s)."
        )

        val initialItems = candidates.mapIndexed { idx, candidate ->
            BatchScanItemRecord(
                id = Ulid.generate(now + idx),
                batchId = batchId,
                sequenceNo = idx + 1,
                uriString = candidate.uriString,
                displayName = candidate.displayName,
                declaredSizeBytes = candidate.declaredSizeBytes,
                status = BatchItemStatus.QUEUED
            )
        }

        val initialBatch = BatchScanRecord(
            id = batchId,
            startedAtUtcMs = now,
            completedAtUtcMs = null,
            status = BatchScanStatus.RUNNING,
            totalCount = initialItems.size,
            completedCount = 0,
            failedCount = 0,
            skippedCount = 0,
            cancelledCount = 0,
            flaggedCount = 0,
            totalBytesProcessed = 0L,
            operationId = opHandle.operationId,
            items = initialItems
        )
        batchRepository.createBatch(initialBatch)
        onBatchCreated(batchId)

        val finalBatch = executeItemsSequentially(
            batch = initialBatch,
            itemsToRun = initialItems,
            controller = controller,
            opHandle = opHandle,
            onItemProgress = onItemProgress
        )
        Outcome.Success(finalBatch)
    }

    suspend fun retryFailedItems(
        batchId: String,
        controller: BatchExecutionController,
        onItemProgress: (itemId: String, progress: ImportProgress) -> Unit = { _, _ -> }
    ): Outcome<BatchScanRecord> = withContext(dispatchers.io) {
        val existing = batchRepository.getBatchById(batchId)
            ?: return@withContext Outcome.Failure(DomainError.StorageUnavailable("Batch record not found."))

        val retryTargets = existing.items.filter { it.status.isRetryable }
        if (retryTargets.isEmpty()) {
            return@withContext Outcome.Success(existing)
        }

        val now = clock.nowUtcMs()
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.BATCH_FILE_SCAN,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "SCAN_BATCH",
            subjectId = batchId,
            summaryCode = "BATCH_SCAN_RETRY_STARTED",
            summaryText = "Retrying ${retryTargets.size} unfinished file(s) in batch."
        )

        val resetItems = existing.items.map { item ->
            if (item.status.isRetryable) {
                val queued = item.copy(
                    status = BatchItemStatus.QUEUED,
                    errorCode = null,
                    errorMessage = null,
                    startedAtUtcMs = null,
                    completedAtUtcMs = null
                )
                batchRepository.updateItem(queued)
                queued
            } else {
                item
            }
        }

        val runningBatch = existing.copy(
            status = BatchScanStatus.RUNNING,
            completedAtUtcMs = null,
            operationId = opHandle.operationId,
            items = resetItems
        )
        batchRepository.updateBatch(runningBatch)

        val finalBatch = executeItemsSequentially(
            batch = runningBatch,
            itemsToRun = resetItems.filter { it.status == BatchItemStatus.QUEUED },
            controller = controller,
            opHandle = opHandle,
            onItemProgress = onItemProgress
        )
        Outcome.Success(finalBatch)
    }

    private suspend fun executeItemsSequentially(
        batch: BatchScanRecord,
        itemsToRun: List<BatchScanItemRecord>,
        controller: BatchExecutionController,
        opHandle: com.example.sentinel.domain.repository.OperationHandle,
        onItemProgress: (itemId: String, progress: ImportProgress) -> Unit
    ): BatchScanRecord {
        val mutableItems = batch.items.associateBy { it.id }.toMutableMap()
        var totalBytesProcessed = batch.totalBytesProcessed

        for (queuedItem in itemsToRun) {
            val currentItem = mutableItems[queuedItem.id] ?: continue

            if (controller.isCancelRemainingRequested()) {
                val cancelled = currentItem.copy(
                    status = BatchItemStatus.CANCELLED,
                    completedAtUtcMs = clock.nowUtcMs(),
                    errorCode = "BATCH_CANCELLED",
                    errorMessage = "Cancelled before scanning."
                )
                mutableItems[cancelled.id] = cancelled
                batchRepository.updateItem(cancelled)
                operationRecorder.skipStep(
                    handle = opHandle,
                    stageCode = "BATCH_ITEM_${cancelled.sequenceNo}",
                    stageLabel = "File ${cancelled.sequenceNo}: ${DiagnosticRedactor.sanitizeText(cancelled.displayName)}",
                    reasonCode = "CANCELLED_REMAINING"
                )
                persistBatchSummary(batch, mutableItems.values.sortedBy { it.sequenceNo }, totalBytesProcessed, BatchScanStatus.RUNNING, null)
                continue
            }

            if (controller.isSkipped(currentItem.id)) {
                val skipped = currentItem.copy(
                    status = BatchItemStatus.SKIPPED,
                    completedAtUtcMs = clock.nowUtcMs(),
                    errorCode = "BATCH_ITEM_SKIPPED",
                    errorMessage = "Skipped by user."
                )
                mutableItems[skipped.id] = skipped
                batchRepository.updateItem(skipped)
                operationRecorder.skipStep(
                    handle = opHandle,
                    stageCode = "BATCH_ITEM_${skipped.sequenceNo}",
                    stageLabel = "File ${skipped.sequenceNo}: ${DiagnosticRedactor.sanitizeText(skipped.displayName)}",
                    reasonCode = "USER_SKIPPED"
                )
                persistBatchSummary(batch, mutableItems.values.sortedBy { it.sequenceNo }, totalBytesProcessed, BatchScanStatus.RUNNING, null)
                continue
            }

            val itemStart = clock.nowUtcMs()
            val scanning = currentItem.copy(
                status = BatchItemStatus.SCANNING,
                startedAtUtcMs = itemStart
            )
            mutableItems[scanning.id] = scanning
            batchRepository.updateItem(scanning)

            val step = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "BATCH_ITEM_${scanning.sequenceNo}",
                stageLabel = "File ${scanning.sequenceNo}: ${DiagnosticRedactor.sanitizeText(scanning.displayName)}"
            )

            var itemOutcome: Outcome<com.example.sentinel.domain.entity.FileAnalysisRecord>? = null
            var itemCancelled = false
            var unexpectedError: Throwable? = null

            try {
                coroutineScope {
                    val job = launch {
                        itemOutcome = importAndAnalyzeFile(scanning.uriString) { progress ->
                            onItemProgress(scanning.id, progress)
                        }
                    }
                    controller.attachCurrentJob(job)
                    job.join()
                    if (job.isCancelled) {
                        itemCancelled = true
                    }
                }
            } catch (ce: CancellationException) {
                if (controller.wasCurrentItemCancelledByUser()) {
                    itemCancelled = true
                } else {
                    // Parent scope cancelled (e.g., ViewModel cleared / process stopping)
                    val interrupted = scanning.copy(
                        status = BatchItemStatus.INTERRUPTED,
                        completedAtUtcMs = clock.nowUtcMs(),
                        errorCode = "BATCH_INTERRUPTED",
                        errorMessage = "Interrupted before completion."
                    )
                    mutableItems[interrupted.id] = interrupted
                    batchRepository.updateItem(interrupted)
                    operationRecorder.cancelStep(
                        step = step,
                        details = mapOf("reason" to "BATCH_INTERRUPTED")
                    )
                    val finalItems = mutableItems.values.sortedBy { it.sequenceNo }
                    persistBatchSummary(batch, finalItems, totalBytesProcessed, BatchScanStatus.INTERRUPTED, clock.nowUtcMs())
                    operationRecorder.cancelOperation(
                        handle = opHandle,
                        summaryCode = "BATCH_INTERRUPTED",
                        summaryText = "Batch file scan was interrupted."
                    )
                    throw ce
                }
            } catch (t: Throwable) {
                if (DiagnosticRedactor.isFatalError(t)) throw t
                unexpectedError = t
            } finally {
                controller.attachCurrentJob(null)
            }

            val itemEnd = clock.nowUtcMs()
            val finishedItem = when {
                itemCancelled || controller.wasCurrentItemCancelledByUser() -> {
                    operationRecorder.cancelStep(
                        step = step,
                        details = mapOf("reason" to "USER_CANCELLED_ITEM")
                    )
                    scanning.copy(
                        status = BatchItemStatus.CANCELLED,
                        completedAtUtcMs = itemEnd,
                        errorCode = "ITEM_CANCELLED",
                        errorMessage = "Cancelled by user."
                    )
                }

                unexpectedError != null -> {
                    val msg = DiagnosticRedactor.sanitizeText(unexpectedError.message ?: "Unexpected failure")
                    operationRecorder.failStep(
                        step = step,
                        errorCode = "BATCH_ITEM_EXCEPTION",
                        errorType = unexpectedError::class.java.simpleName
                    )
                    scanning.copy(
                        status = BatchItemStatus.FAILED,
                        completedAtUtcMs = itemEnd,
                        errorCode = "BATCH_ITEM_EXCEPTION",
                        errorMessage = msg
                    )
                }

                else -> when (val res = itemOutcome) {
                    is Outcome.Success -> {
                        val rec = res.value
                        totalBytesProcessed += rec.sample.sizeBytes
                        val itemStatus = if (rec.status == AnalysisStatus.PARTIAL_LIMIT_HIT) {
                            BatchItemStatus.PARTIAL
                        } else {
                            BatchItemStatus.COMPLETED
                        }
                        operationRecorder.completeStep(
                            step = step,
                            status = if (itemStatus == BatchItemStatus.PARTIAL) StepStatus.PARTIAL else StepStatus.SUCCESS,
                            bytesInput = rec.sample.sizeBytes,
                            itemsEmitted = rec.findings.size,
                            details = mapOf(
                                "analysisId" to rec.id,
                                "verdict" to rec.verdict.name
                            )
                        )
                        scanning.copy(
                            status = itemStatus,
                            analysisId = rec.id,
                            verdict = rec.verdict,
                            completedAtUtcMs = itemEnd
                        )
                    }

                    is Outcome.Failure -> {
                        val errCode = res.error::class.java.simpleName
                        operationRecorder.failStep(
                            step = step,
                            errorCode = errCode,
                            details = mapOf("reason" to DiagnosticRedactor.sanitizeText(res.error.userMessage))
                        )
                        scanning.copy(
                            status = BatchItemStatus.FAILED,
                            completedAtUtcMs = itemEnd,
                            errorCode = errCode,
                            errorMessage = res.error.userMessage
                        )
                    }

                    null -> {
                        operationRecorder.cancelStep(
                            step = step,
                            details = mapOf("reason" to "USER_CANCELLED_ITEM")
                        )
                        scanning.copy(
                            status = BatchItemStatus.CANCELLED,
                            completedAtUtcMs = itemEnd,
                            errorCode = "ITEM_CANCELLED",
                            errorMessage = "Cancelled by user."
                        )
                    }
                }
            }

            mutableItems[finishedItem.id] = finishedItem
            batchRepository.updateItem(finishedItem)
            persistBatchSummary(
                batch = batch,
                orderedItems = mutableItems.values.sortedBy { it.sequenceNo },
                totalBytesProcessed = totalBytesProcessed,
                status = BatchScanStatus.RUNNING,
                completedAtUtcMs = null
            )
        }

        val finalOrderedItems = mutableItems.values.sortedBy { it.sequenceNo }
        val finalStatus = BatchScanPolicy.computeFinalBatchStatus(
            itemStatuses = finalOrderedItems.map { it.status },
            cancelledRemaining = controller.isCancelRemainingRequested()
        )
        val completedAt = clock.nowUtcMs()
        val finalBatch = persistBatchSummary(
            batch = batch,
            orderedItems = finalOrderedItems,
            totalBytesProcessed = totalBytesProcessed,
            status = finalStatus,
            completedAtUtcMs = completedAt
        )

        val summaryText = "Batch finished (${finalStatus.displayLabel}): " +
            "${finalBatch.completedCount} completed, ${finalBatch.failedCount} failed, " +
            "${finalBatch.skippedCount} skipped, ${finalBatch.cancelledCount} cancelled."

        when (finalStatus) {
            BatchScanStatus.COMPLETED -> operationRecorder.completeOperation(
                handle = opHandle,
                summaryCode = "BATCH_SCAN_COMPLETED",
                summaryText = summaryText,
                checksRunCount = finalBatch.completedCount,
                checksSkippedCount = finalBatch.skippedCount + finalBatch.cancelledCount,
                findingsCount = finalBatch.flaggedCount,
                resultRefKind = "SCAN_BATCH",
                resultRefId = finalBatch.id
            )
            BatchScanStatus.PARTIAL, BatchScanStatus.INTERRUPTED, BatchScanStatus.RUNNING -> operationRecorder.markOperationPartial(
                handle = opHandle,
                summaryCode = "BATCH_SCAN_${finalStatus.name}",
                summaryText = summaryText,
                checksRunCount = finalBatch.completedCount,
                checksSkippedCount = finalBatch.skippedCount + finalBatch.cancelledCount,
                findingsCount = finalBatch.flaggedCount,
                resultRefKind = "SCAN_BATCH",
                resultRefId = finalBatch.id
            )
            BatchScanStatus.CANCELLED -> operationRecorder.cancelOperation(
                handle = opHandle,
                summaryCode = "BATCH_SCAN_CANCELLED",
                summaryText = summaryText,
                checksRunCount = finalBatch.completedCount,
                checksSkippedCount = finalBatch.skippedCount + finalBatch.cancelledCount
            )
            BatchScanStatus.FAILED -> operationRecorder.failOperation(
                handle = opHandle,
                errorCode = "BATCH_SCAN_FAILED",
                summaryText = summaryText,
                checksRunCount = finalBatch.completedCount,
                checksSkippedCount = finalBatch.skippedCount + finalBatch.cancelledCount
            )
        }

        return finalBatch
    }

    private suspend fun persistBatchSummary(
        batch: BatchScanRecord,
        orderedItems: List<BatchScanItemRecord>,
        totalBytesProcessed: Long,
        status: BatchScanStatus,
        completedAtUtcMs: Long?
    ): BatchScanRecord {
        val completedCount = orderedItems.count {
            it.status == BatchItemStatus.COMPLETED || it.status == BatchItemStatus.PARTIAL
        }
        val failedCount = orderedItems.count { it.status == BatchItemStatus.FAILED }
        val skippedCount = orderedItems.count { it.status == BatchItemStatus.SKIPPED }
        val cancelledCount = orderedItems.count { it.status == BatchItemStatus.CANCELLED }
        val flaggedCount = orderedItems.count {
            it.verdict == Verdict.SUSPICIOUS ||
                it.verdict == Verdict.LIKELY_MALICIOUS ||
                it.verdict == Verdict.KNOWN_MALICIOUS
        }
        val updated = batch.copy(
            status = status,
            completedAtUtcMs = completedAtUtcMs,
            totalCount = orderedItems.size,
            completedCount = completedCount,
            failedCount = failedCount,
            skippedCount = skippedCount,
            cancelledCount = cancelledCount,
            flaggedCount = flaggedCount,
            totalBytesProcessed = totalBytesProcessed,
            items = orderedItems
        )
        batchRepository.updateBatch(updated)
        return updated
    }
}
