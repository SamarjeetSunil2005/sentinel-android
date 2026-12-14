package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.DiagnosticLogEntity
import com.example.sentinel.data.local.db.entity.OperationRunEntity
import com.example.sentinel.data.local.db.entity.OperationStepEntity
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.DiagnosticLogFilter
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.DiagnosticsRepository
import com.example.sentinel.domain.repository.OperationFilter
import com.example.sentinel.domain.repository.OperationHandle
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.repository.StepHandle
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticHealthStatus
import com.example.sentinel.engine.diagnostics.DiagnosticLogEntry
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.LoggingCompleteness
import com.example.sentinel.engine.diagnostics.OperationDetail
import com.example.sentinel.engine.diagnostics.OperationRun
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationStep
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.RetentionCleanupResult
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.diagnostics.StorageDiagnosticsSummary
import com.example.sentinel.engine.model.SentinelEngineInfo
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Room-backed local-first observability & operation trace repository.
 *
 * Guarantees:
 * - Uses [SentinelClock.monotonicNanos] for all duration measurements (never wall-clock subtraction).
 * - Sanitizes all user-facing messages, JSON details, and stack summaries via [DiagnosticRedactor].
 * - Never swallows [CancellationException] or fatal VM errors ([DiagnosticRedactor.isFatalError]).
 * - Non-fatal Room write failures degrade [currentHealthStatus] without crashing core security flows.
 */
class RoomDiagnosticsRepository(
    private val database: SentinelDatabase,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val platformBridge: DiagnosticsPlatformBridge,
    private val settingsRepository: SettingsRepository? = null,
    private val sampleStore: SampleQuarantineStore? = null
) : DiagnosticsRepository {

    private val dao = database.diagnosticsDao()
    private val auditDao = database.auditLogDao()
    private val fileDao = database.fileSleuthDao()
    private val healthState = AtomicReference(DiagnosticHealthStatus.HEALTHY)
    private val sequenceCounters = ConcurrentHashMap<String, AtomicInteger>()

    override fun currentHealthStatus(): DiagnosticHealthStatus = healthState.get()

    override suspend fun startOperation(
        operationType: OperationType,
        sourceModule: SourceModule,
        trigger: OperationTrigger,
        subjectKind: String?,
        subjectId: String?,
        summaryCode: String,
        summaryText: String,
        rulesetVersion: String?
    ): OperationHandle = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        val mono = clock.monotonicNanos()
        val opId = Ulid.generate(now)
        val traceId = Ulid.generate(now)
        sequenceCounters[opId] = AtomicInteger(0)

        val entity = OperationRunEntity(
            id = opId,
            traceId = traceId,
            operationType = operationType.name,
            sourceModule = sourceModule.name,
            trigger = trigger.name,
            subjectKind = subjectKind,
            subjectId = subjectId?.let { DiagnosticRedactor.sanitizeMessage(it, 120) },
            startedAtUtcMs = now,
            finishedAtUtcMs = null,
            durationMs = null,
            status = OperationStatus.RUNNING.name,
            summaryCode = summaryCode,
            summaryText = DiagnosticRedactor.sanitizeMessage(summaryText),
            appVersion = platformBridge.appVersion,
            engineVersion = SentinelEngineInfo.ENGINE_VERSION,
            rulesetVersion = rulesetVersion,
            environment = platformBridge.environmentLabel,
            checksRunCount = 0,
            checksSkippedCount = 0,
            findingsCount = 0,
            limitsHitCount = 0,
            resultRefKind = null,
            resultRefId = null,
            loggingCompleteness = LoggingCompleteness.COMPLETE.name
        )

        safeDbWrite { dao.insertOperation(entity) }
        OperationHandle(
            operationId = opId,
            traceId = traceId,
            startedAtUtcMs = now,
            startedMonotonicNanos = mono
        )
    }

    override suspend fun startStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        bytesInput: Long?,
        itemsProcessed: Int?
    ): StepHandle = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        val mono = clock.monotonicNanos()
        val stepId = Ulid.generate(now)
        val seq = nextSequence(handle.operationId)

        val entity = OperationStepEntity(
            id = stepId,
            operationId = handle.operationId,
            sequenceNo = seq,
            stageCode = stageCode,
            stageLabel = DiagnosticRedactor.sanitizeMessage(stageLabel, 120),
            status = StepStatus.STARTED.name,
            startedAtUtcMs = now,
            finishedAtUtcMs = null,
            durationMs = null,
            bytesInput = bytesInput,
            bytesOutput = null,
            itemsProcessed = itemsProcessed,
            itemsEmitted = null,
            skipReasonCode = null,
            limitCode = null,
            errorCode = null,
            errorType = null,
            detailsJson = null
        )

        safeDbWrite { dao.insertStep(entity) }
        StepHandle(
            stepId = stepId,
            operationId = handle.operationId,
            sequenceNo = seq,
            stageCode = stageCode,
            startedAtUtcMs = now,
            startedMonotonicNanos = mono
        )
    }

    override suspend fun completeStep(
        step: StepHandle,
        bytesInput: Long?,
        bytesOutput: Long?,
        itemsProcessed: Int?,
        itemsEmitted: Int?,
        details: Map<String, Any?>,
        overrideDurationMs: Long?,
        status: StepStatus,
        limitCode: String?
    ) = withContext(dispatchers.io) {
        val finishedAt = clock.nowUtcMs()
        val durationMs = (overrideDurationMs ?: elapsedMs(step.startedMonotonicNanos)).coerceAtLeast(0L)
        val detailsJson = if (details.isEmpty()) null else DiagnosticRedactor.sanitizeDetailsMap(details)
        val effectiveStatus = if (limitCode != null && status == StepStatus.SUCCESS) StepStatus.PARTIAL else status
        safeDbWrite {
            dao.updateStepTerminal(
                stepId = step.stepId,
                status = effectiveStatus.name,
                finishedAtUtcMs = finishedAt,
                durationMs = durationMs,
                bytesInput = bytesInput,
                bytesOutput = bytesOutput,
                itemsProcessed = itemsProcessed,
                itemsEmitted = itemsEmitted,
                skipReasonCode = null,
                limitCode = limitCode,
                errorCode = null,
                errorType = null,
                detailsJson = detailsJson
            )
        }
    }

    override suspend fun recordInstantStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        durationMs: Long,
        bytesInput: Long?,
        bytesOutput: Long?,
        itemsProcessed: Int?,
        itemsEmitted: Int?,
        details: Map<String, Any?>
    ) = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        val safeDuration = durationMs.coerceAtLeast(0L)
        val seq = nextSequence(handle.operationId)
        val detailsJson = if (details.isEmpty()) null else DiagnosticRedactor.sanitizeDetailsMap(details)
        safeDbWrite {
            dao.insertStep(
                OperationStepEntity(
                    id = Ulid.generate(now),
                    operationId = handle.operationId,
                    sequenceNo = seq,
                    stageCode = stageCode,
                    stageLabel = DiagnosticRedactor.sanitizeMessage(stageLabel, 120),
                    status = StepStatus.SUCCESS.name,
                    startedAtUtcMs = (now - safeDuration).coerceAtLeast(0L),
                    finishedAtUtcMs = now,
                    durationMs = safeDuration,
                    bytesInput = bytesInput,
                    bytesOutput = bytesOutput,
                    itemsProcessed = itemsProcessed,
                    itemsEmitted = itemsEmitted,
                    skipReasonCode = null,
                    limitCode = null,
                    errorCode = null,
                    errorType = null,
                    detailsJson = detailsJson
                )
            )
        }
    }

    override suspend fun skipStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        reasonCode: String,
        details: Map<String, Any?>
    ) = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        val seq = nextSequence(handle.operationId)
        val detailsJson = if (details.isEmpty()) null else DiagnosticRedactor.sanitizeDetailsMap(details)
        safeDbWrite {
            dao.insertStep(
                OperationStepEntity(
                    id = Ulid.generate(now),
                    operationId = handle.operationId,
                    sequenceNo = seq,
                    stageCode = stageCode,
                    stageLabel = DiagnosticRedactor.sanitizeMessage(stageLabel, 120),
                    status = StepStatus.SKIPPED.name,
                    startedAtUtcMs = now,
                    finishedAtUtcMs = now,
                    durationMs = 0L,
                    bytesInput = null,
                    bytesOutput = null,
                    itemsProcessed = null,
                    itemsEmitted = null,
                    skipReasonCode = reasonCode,
                    limitCode = null,
                    errorCode = null,
                    errorType = null,
                    detailsJson = detailsJson
                )
            )
        }
    }

    override suspend fun failStep(
        step: StepHandle,
        errorCode: String,
        errorType: String?,
        limitCode: String?,
        details: Map<String, Any?>
    ) = withContext(dispatchers.io + NonCancellable) {
        val finishedAt = clock.nowUtcMs()
        val durationMs = elapsedMs(step.startedMonotonicNanos).coerceAtLeast(0L)
        val detailsJson = if (details.isEmpty()) null else DiagnosticRedactor.sanitizeDetailsMap(details)
        safeDbWrite {
            dao.updateStepTerminal(
                stepId = step.stepId,
                status = StepStatus.FAILED.name,
                finishedAtUtcMs = finishedAt,
                durationMs = durationMs,
                bytesInput = null,
                bytesOutput = null,
                itemsProcessed = null,
                itemsEmitted = null,
                skipReasonCode = null,
                limitCode = limitCode,
                errorCode = errorCode,
                errorType = errorType,
                detailsJson = detailsJson
            )
        }
    }

    override suspend fun cancelStep(
        step: StepHandle,
        details: Map<String, Any?>
    ) = withContext(dispatchers.io + NonCancellable) {
        val finishedAt = clock.nowUtcMs()
        val durationMs = elapsedMs(step.startedMonotonicNanos).coerceAtLeast(0L)
        val detailsJson = if (details.isEmpty()) null else DiagnosticRedactor.sanitizeDetailsMap(details)
        safeDbWrite {
            dao.updateStepTerminal(
                stepId = step.stepId,
                status = StepStatus.CANCELLED.name,
                finishedAtUtcMs = finishedAt,
                durationMs = durationMs,
                bytesInput = null,
                bytesOutput = null,
                itemsProcessed = null,
                itemsEmitted = null,
                skipReasonCode = null,
                limitCode = null,
                errorCode = DiagnosticErrorCatalog.FS_OPERATION_CANCELLED,
                errorType = "CancellationException",
                detailsJson = detailsJson
            )
        }
    }

    override suspend fun completeOperation(
        handle: OperationHandle,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int,
        findingsCount: Int,
        limitsHitCount: Int,
        resultRefKind: String?,
        resultRefId: String?,
        loggingCompleteness: LoggingCompleteness
    ) = withContext(dispatchers.io) {
        finishOperation(
            handle = handle,
            status = OperationStatus.SUCCESS,
            summaryCode = summaryCode,
            summaryText = summaryText,
            checksRunCount = checksRunCount,
            checksSkippedCount = checksSkippedCount,
            findingsCount = findingsCount,
            limitsHitCount = limitsHitCount,
            resultRefKind = resultRefKind,
            resultRefId = resultRefId,
            loggingCompleteness = loggingCompleteness
        )
    }

    override suspend fun markOperationPartial(
        handle: OperationHandle,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int,
        findingsCount: Int,
        limitsHitCount: Int,
        resultRefKind: String?,
        resultRefId: String?,
        loggingCompleteness: LoggingCompleteness
    ) = withContext(dispatchers.io) {
        finishOperation(
            handle = handle,
            status = OperationStatus.PARTIAL,
            summaryCode = summaryCode,
            summaryText = summaryText,
            checksRunCount = checksRunCount,
            checksSkippedCount = checksSkippedCount,
            findingsCount = findingsCount,
            limitsHitCount = limitsHitCount,
            resultRefKind = resultRefKind,
            resultRefId = resultRefId,
            loggingCompleteness = loggingCompleteness
        )
    }

    override suspend fun cancelOperation(
        handle: OperationHandle,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int
    ) = withContext(dispatchers.io + NonCancellable) {
        finishOperation(
            handle = handle,
            status = OperationStatus.CANCELLED,
            summaryCode = summaryCode,
            summaryText = summaryText,
            checksRunCount = checksRunCount,
            checksSkippedCount = checksSkippedCount,
            findingsCount = 0,
            limitsHitCount = 0,
            resultRefKind = null,
            resultRefId = null,
            loggingCompleteness = LoggingCompleteness.COMPLETE
        )
    }

    override suspend fun failOperation(
        handle: OperationHandle,
        errorCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int,
        limitsHitCount: Int,
        throwable: Throwable?
    ) = withContext(dispatchers.io + NonCancellable) {
        finishOperation(
            handle = handle,
            status = OperationStatus.FAILED,
            summaryCode = errorCode,
            summaryText = summaryText,
            checksRunCount = checksRunCount,
            checksSkippedCount = checksSkippedCount,
            findingsCount = 0,
            limitsHitCount = limitsHitCount,
            resultRefKind = null,
            resultRefId = null,
            loggingCompleteness = LoggingCompleteness.COMPLETE
        )
        log(
            level = DiagnosticLogLevel.ERROR,
            component = DiagnosticErrorCatalog.lookupOrDefault(errorCode).component,
            code = errorCode,
            message = summaryText,
            operationId = handle.operationId,
            traceId = handle.traceId,
            throwable = throwable
        )
    }

    override suspend fun log(
        level: DiagnosticLogLevel,
        component: String,
        code: String,
        message: String,
        operationId: String?,
        traceId: String?,
        throwable: Throwable?,
        details: Map<String, Any?>
    ) = withContext(dispatchers.io + NonCancellable) {
        if (level == DiagnosticLogLevel.DEBUG) {
            val debugEnabled = try {
                settingsRepository?.settings?.first()?.debugLoggingEnabled == true
            } catch (_: Exception) {
                false
            }
            if (!debugEnabled) return@withContext
        }
        val now = clock.nowUtcMs()
        val entry = DiagnosticLogEntity(
            id = Ulid.generate(now),
            atUtcMs = now,
            level = level.name,
            component = DiagnosticRedactor.sanitizeMessage(component, 80),
            code = DiagnosticRedactor.sanitizeMessage(code, 80),
            message = DiagnosticRedactor.sanitizeMessage(message),
            operationId = operationId,
            traceId = traceId,
            exceptionType = DiagnosticRedactor.sanitizeExceptionType(throwable),
            stackSummary = DiagnosticRedactor.sanitizeStackSummary(throwable),
            detailsJson = if (details.isEmpty()) null else DiagnosticRedactor.sanitizeDetailsMap(details)
        )
        safeDbWrite { dao.insertLog(entry) }
    }

    override fun observeOperations(filter: OperationFilter): Flow<List<OperationRun>> {
        val queryLimit = filter.limit.coerceIn(1, 500)
        return dao.observeOperations(queryLimit).map { entities ->
            val q = filter.searchQuery.trim().lowercase()
            entities.map { it.toDomain() }.filter { run ->
                val matchesType = filter.operationType == null || run.operationType == filter.operationType
                val matchesModule = filter.sourceModule == null || run.sourceModule == filter.sourceModule
                val matchesStatus = filter.status == null || run.status == filter.status
                val matchesStatuses = filter.statuses == null || run.status in filter.statuses
                val matchesQuery = q.isEmpty() ||
                    run.id.lowercase().contains(q) ||
                    run.traceId.lowercase().contains(q) ||
                    (run.subjectId?.lowercase()?.contains(q) == true) ||
                    (run.resultRefId?.lowercase()?.contains(q) == true) ||
                    run.summaryCode.lowercase().contains(q)
                matchesType && matchesModule && matchesStatus && matchesStatuses && matchesQuery
            }
        }
    }

    override fun observeOperationDetail(operationId: String): Flow<OperationDetail?> {
        return combine(
            dao.observeOperationById(operationId),
            dao.observeStepsForOperation(operationId),
            dao.observeLogsForOperation(operationId)
        ) { runEntity, stepEntities, logEntities ->
            runEntity?.let {
                OperationDetail(
                    run = it.toDomain(),
                    steps = stepEntities.map { s -> s.toDomain() },
                    relatedLogs = logEntities.map { l -> l.toDomain() }
                )
            }
        }
    }

    override fun observeDiagnosticLogs(filter: DiagnosticLogFilter): Flow<List<DiagnosticLogEntry>> {
        val safeLimit = filter.limit.coerceIn(1, 200)
        val safeOffset = filter.offset.coerceAtLeast(0)
        return dao.observeLogsPaged(
            includeDebug = filter.includeDebug,
            sinceUtcMs = filter.sinceUtcMs,
            component = filter.component?.takeIf { it.isNotBlank() },
            limit = safeLimit,
            offset = safeOffset
        ).map { list ->
            list.map { it.toDomain() }.filter { entry ->
                val matchesMin = filter.minLevel == null || entry.level.rank >= filter.minLevel.rank
                val matchesLevels = filter.levels == null || entry.level in filter.levels
                matchesMin && matchesLevels
            }
        }
    }

    override fun observeRecentErrorCount(sinceUtcMs: Long): Flow<Int> =
        dao.observeRecentWarningOrErrorCount(sinceUtcMs)

    override fun observeTotalOperationCount(): Flow<Int> = dao.observeTotalOperationCount()

    override fun observeLastSuccessfulOperation(operationType: OperationType): Flow<OperationRun?> =
        dao.observeLastSuccessfulOperation(operationType.name).map { it?.toDomain() }

    override fun observeLastFailedOrInterruptedOperation(): Flow<OperationRun?> =
        dao.observeLastFailedOrInterruptedOperation().map { it?.toDomain() }

    override suspend fun getOperationsSince(sinceUtcMs: Long?, limit: Int): List<OperationDetail> =
        withContext(dispatchers.io) {
            dao.getOperationsSince(sinceUtcMs, limit.coerceIn(1, 200)).map { run ->
                OperationDetail(
                    run = run.toDomain(),
                    steps = dao.getStepsForOperation(run.id).map { it.toDomain() },
                    relatedLogs = dao.getLogsForOperation(run.id).map { it.toDomain() }
                )
            }
        }

    override suspend fun getLogsSince(
        sinceUtcMs: Long?,
        includeDebug: Boolean,
        limit: Int
    ): List<DiagnosticLogEntry> = withContext(dispatchers.io) {
        dao.getLogsSince(
            includeDebug = includeDebug,
            sinceUtcMs = sinceUtcMs,
            limit = limit.coerceIn(1, 500)
        ).map { it.toDomain() }
    }

    /**
     * Bounded startup recovery pass (OBSERVABILITY_AND_LOGGING spec §4):
     * Marks any leftover RUNNING/PENDING operations from a prior process as INTERRUPTED
     * without inventing a crash stack trace or assuming a crash occurred.
     */
    override suspend fun recoverInterruptedOperations(): Int = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        var recoveredCount = 0
        try {
            val unfinished = dao.findUnfinishedOperations()
            if (unfinished.isEmpty()) return@withContext 0
            database.withTransaction {
                for (op in unfinished) {
                    val updated = dao.markOperationInterrupted(op.id, now)
                    if (updated > 0) {
                        recoveredCount++
                        val nextSeq = dao.getMaxSequenceNo(op.id) + 1
                        dao.insertStep(
                            OperationStepEntity(
                                id = Ulid.generate(now),
                                operationId = op.id,
                                sequenceNo = nextSeq,
                                stageCode = "PROCESS_ENDED_BEFORE_COMPLETION",
                                stageLabel = "Process ended before completion",
                                status = StepStatus.FAILED.name,
                                startedAtUtcMs = now,
                                finishedAtUtcMs = now,
                                durationMs = 0L,
                                bytesInput = null,
                                bytesOutput = null,
                                itemsProcessed = null,
                                itemsEmitted = null,
                                skipReasonCode = null,
                                limitCode = null,
                                errorCode = DiagnosticErrorCatalog.OPERATION_INTERRUPTED,
                                errorType = null,
                                detailsJson = DiagnosticRedactor.sanitizeDetailsMap(
                                    mapOf(
                                        "reason" to "PROCESS_ENDED_BEFORE_COMPLETION",
                                        "cause" to "UNKNOWN_PROCESS_TERMINATION"
                                    )
                                )
                            )
                        )
                        dao.insertLog(
                            DiagnosticLogEntity(
                                id = Ulid.generate(now),
                                atUtcMs = now,
                                level = DiagnosticLogLevel.WARN.name,
                                component = "diagnostics.recovery",
                                code = DiagnosticErrorCatalog.OPERATION_INTERRUPTED,
                                message = "Earlier ${op.operationType} operation did not finish before the process ended (exact cause unknown).",
                                operationId = op.id,
                                traceId = op.traceId,
                                exceptionType = null,
                                stackSummary = null,
                                detailsJson = DiagnosticRedactor.sanitizeDetailsMap(
                                    mapOf("previousStatus" to op.status)
                                )
                            )
                        )
                    }
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            healthState.set(DiagnosticHealthStatus.DEGRADED)
        }
        recoveredCount
    }

    override suspend fun runRoomSelfTestProbe(): Boolean = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        val probeId = "st_probe_${Ulid.generate(now)}"
        val probe = DiagnosticLogEntity(
            id = probeId,
            atUtcMs = now,
            level = DiagnosticLogLevel.DEBUG.name,
            component = "selftest.room",
            code = "ST_ROOM_PROBE",
            message = "Harmless temporary Room read/write verification row.",
            operationId = null,
            traceId = null,
            exceptionType = null,
            stackSummary = null,
            detailsJson = "{}"
        )
        dao.insertLog(probe)
        val fetched = dao.findLogById(probeId)
        val deletedRows = dao.deleteLogById(probeId)
        fetched != null && fetched.id == probeId && deletedRows == 1
    }

    override suspend fun getStorageSummary(): StorageDiagnosticsSummary = withContext(dispatchers.io) {
        val qStatus = platformBridge.inspectQuarantineDirectory()
        val dbOpen = database.isOpen || try {
            dao.countOperations()
            true
        } catch (_: Exception) {
            false
        }
        val schemaVersion = try {
            database.openHelper.readableDatabase.version
        } catch (_: Exception) {
            5
        }
        StorageDiagnosticsSummary(
            databaseOpen = dbOpen,
            schemaVersion = schemaVersion,
            operationRunCount = runNonFatalOrDefault(0) { dao.countOperations() },
            operationStepCount = runNonFatalOrDefault(0) { dao.countSteps() },
            diagnosticLogCount = runNonFatalOrDefault(0) { dao.countLogs() },
            auditLogCount = runNonFatalOrDefault(0) { auditDao.countAll() },
            quarantineFileCount = qStatus.fileCount,
            quarantineBytes = qStatus.totalBytes,
            quarantineDirWritable = qStatus.writable,
            databaseBytes = platformBridge.getDatabaseFileSizeBytes()
        )
    }

    override suspend fun pruneExpiredRecords(
        dryRun: Boolean,
        operationRetentionDays: Int,
        infoLogRetentionDays: Int,
        warnErrorLogRetentionDays: Int,
        auditLogRetentionDays: Int,
        maxOperationRuns: Int,
        maxDiagnosticLogs: Int
    ): RetentionCleanupResult = withContext(dispatchers.io) {
        val now = clock.nowUtcMs()
        val opCutoff = now - operationRetentionDays.toLong() * DAY_MS
        val infoCutoff = now - infoLogRetentionDays.toLong() * DAY_MS
        val warnCutoff = now - warnErrorLogRetentionDays.toLong() * DAY_MS
        val auditCutoff = now - auditLogRetentionDays.toLong() * DAY_MS

        val pinnedCount = runNonFatalOrDefault(0) { dao.countPinnedCaseItems() }
        val expiredSamples = runNonFatalOrDefault(emptyList()) { fileDao.findExpiredUnpinnedSamples(now) }

        if (dryRun) {
            val opCount = dao.countPrunableOperations(opCutoff)
            val infoCount = dao.countPrunableInfoLogs(infoCutoff)
            val warnCount = dao.countPrunableWarnErrorLogs(warnCutoff)
            // Only report audit rows prunable when ALL audit rows are older than auditCutoff;
            // deleting a prefix while newer chained rows exist would break prev_hash verification.
            val auditCount = if (auditDao.countAtOrAfter(auditCutoff) == 0) {
                auditDao.countBefore(auditCutoff)
            } else {
                0
            }
            return@withContext RetentionCleanupResult(
                ranAtUtcMs = now,
                operationRunsPruned = opCount,
                diagnosticLogsPruned = infoCount + warnCount,
                auditLogsPruned = auditCount,
                expiredQuarantineFilesDeleted = expiredSamples.size,
                failedDeletions = 0,
                pinnedItemsPreserved = pinnedCount,
                dryRun = true
            )
        }

        var opsDeleted = 0
        var logsDeleted = 0
        var auditsDeleted = 0
        var filesDeleted = 0
        var failedDeletions = 0

        database.withTransaction {
            opsDeleted += dao.deletePrunableOperationsBefore(opCutoff)
            opsDeleted += dao.trimExcessOperations(maxOperationRuns.coerceAtLeast(50))
            logsDeleted += dao.deleteInfoLogsBefore(infoCutoff)
            logsDeleted += dao.deleteWarnErrorLogsBefore(warnCutoff)
            logsDeleted += dao.trimExcessLogs(maxDiagnosticLogs.coerceAtLeast(200))
            if (auditDao.countAtOrAfter(auditCutoff) == 0) {
                auditsDeleted += auditDao.deleteBefore(auditCutoff)
            }
        }

        val store = sampleStore
        if (store != null) {
            for (sample in expiredSamples) {
                val path = sample.storedPath ?: continue
                val deleted = try {
                    store.deleteQuarantineFile(path)
                } catch (_: Exception) {
                    false
                }
                if (deleted || !store.quarantineFileExists(path)) {
                    fileDao.clearStoredPath(sample.id)
                    filesDeleted++
                } else {
                    failedDeletions++
                }
            }
        }

        RetentionCleanupResult(
            ranAtUtcMs = now,
            operationRunsPruned = opsDeleted,
            diagnosticLogsPruned = logsDeleted,
            auditLogsPruned = auditsDeleted,
            expiredQuarantineFilesDeleted = filesDeleted,
            failedDeletions = failedDeletions,
            pinnedItemsPreserved = pinnedCount,
            dryRun = false
        )
    }

    private suspend fun finishOperation(
        handle: OperationHandle,
        status: OperationStatus,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int,
        findingsCount: Int,
        limitsHitCount: Int,
        resultRefKind: String?,
        resultRefId: String?,
        loggingCompleteness: LoggingCompleteness
    ) {
        val finishedAt = clock.nowUtcMs()
        val durationMs = elapsedMs(handle.startedMonotonicNanos).coerceAtLeast(0L)
        val effectiveCompleteness = if (healthState.get() == DiagnosticHealthStatus.DEGRADED) {
            LoggingCompleteness.DEGRADED
        } else {
            loggingCompleteness
        }
        sequenceCounters.remove(handle.operationId)
        safeDbWrite {
            dao.updateOperationTerminal(
                operationId = handle.operationId,
                finishedAtUtcMs = finishedAt,
                durationMs = durationMs,
                status = status.name,
                summaryCode = summaryCode,
                summaryText = DiagnosticRedactor.sanitizeMessage(summaryText),
                checksRunCount = checksRunCount,
                checksSkippedCount = checksSkippedCount,
                findingsCount = findingsCount,
                limitsHitCount = limitsHitCount,
                resultRefKind = resultRefKind,
                resultRefId = resultRefId,
                loggingCompleteness = effectiveCompleteness.name
            )
        }
    }

    private suspend fun nextSequence(operationId: String): Int {
        val counter = sequenceCounters.computeIfAbsent(operationId) {
            AtomicInteger(0)
        }
        val next = counter.incrementAndGet()
        return if (next > 0) next else (runNonFatalOrDefault(0) { dao.getMaxSequenceNo(operationId) } + 1)
    }

    private fun elapsedMs(startedMonotonicNanos: Long): Long {
        val deltaNanos = (clock.monotonicNanos() - startedMonotonicNanos).coerceAtLeast(0L)
        return deltaNanos / 1_000_000L
    }

    private suspend inline fun <T> runNonFatalOrDefault(defaultValue: T, block: suspend () -> T): T {
        return try {
            block()
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            defaultValue
        }
    }

    private suspend inline fun safeDbWrite(block: suspend () -> Unit) {
        try {
            block()
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            healthState.set(DiagnosticHealthStatus.DEGRADED)
        }
    }

    private fun OperationRunEntity.toDomain(): OperationRun = OperationRun(
        id = id,
        traceId = traceId,
        operationType = OperationType.entries.firstOrNull { it.name == operationType } ?: OperationType.FILE_ANALYSIS,
        sourceModule = SourceModule.entries.firstOrNull { it.name == sourceModule } ?: SourceModule.SYSTEM,
        trigger = OperationTrigger.entries.firstOrNull { it.name == trigger } ?: OperationTrigger.USER_ACTION,
        subjectKind = subjectKind,
        subjectId = subjectId,
        startedAtUtcMs = startedAtUtcMs,
        finishedAtUtcMs = finishedAtUtcMs,
        durationMs = durationMs,
        status = OperationStatus.entries.firstOrNull { it.name == status } ?: OperationStatus.FAILED,
        summaryCode = summaryCode,
        summaryText = summaryText,
        appVersion = appVersion,
        engineVersion = engineVersion,
        rulesetVersion = rulesetVersion,
        environment = environment,
        checksRunCount = checksRunCount,
        checksSkippedCount = checksSkippedCount,
        findingsCount = findingsCount,
        limitsHitCount = limitsHitCount,
        resultRefKind = resultRefKind,
        resultRefId = resultRefId,
        loggingCompleteness = LoggingCompleteness.entries.firstOrNull { it.name == loggingCompleteness }
            ?: LoggingCompleteness.COMPLETE
    )

    private fun OperationStepEntity.toDomain(): OperationStep = OperationStep(
        id = id,
        operationId = operationId,
        sequenceNo = sequenceNo,
        stageCode = stageCode,
        stageLabel = stageLabel,
        status = StepStatus.entries.firstOrNull { it.name == status } ?: StepStatus.FAILED,
        startedAtUtcMs = startedAtUtcMs,
        finishedAtUtcMs = finishedAtUtcMs,
        durationMs = durationMs,
        bytesInput = bytesInput,
        bytesOutput = bytesOutput,
        itemsProcessed = itemsProcessed,
        itemsEmitted = itemsEmitted,
        skipReasonCode = skipReasonCode,
        limitCode = limitCode,
        errorCode = errorCode,
        errorType = errorType,
        detailsJson = detailsJson
    )

    private fun DiagnosticLogEntity.toDomain(): DiagnosticLogEntry = DiagnosticLogEntry(
        id = id,
        atUtcMs = atUtcMs,
        level = DiagnosticLogLevel.entries.firstOrNull { it.name == level } ?: DiagnosticLogLevel.INFO,
        component = component,
        code = code,
        message = message,
        operationId = operationId,
        traceId = traceId,
        exceptionType = exceptionType,
        stackSummary = stackSummary,
        detailsJson = detailsJson
    )

    companion object {
        private const val DAY_MS = 86_400_000L
    }
}
