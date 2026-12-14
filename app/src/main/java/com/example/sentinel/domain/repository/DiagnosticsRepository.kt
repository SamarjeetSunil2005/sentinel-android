package com.example.sentinel.domain.repository

import com.example.sentinel.engine.diagnostics.AuditChainVerification
import com.example.sentinel.engine.diagnostics.AuditLogRecord
import com.example.sentinel.engine.diagnostics.DiagnosticHealthStatus
import com.example.sentinel.engine.diagnostics.DiagnosticLogEntry
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.LoggingCompleteness
import com.example.sentinel.engine.diagnostics.OperationDetail
import com.example.sentinel.engine.diagnostics.OperationRun
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.RetentionCleanupResult
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.diagnostics.StorageDiagnosticsSummary
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.flow.Flow

data class OperationHandle(
    val operationId: String,
    val traceId: String,
    val startedAtUtcMs: Long,
    val startedMonotonicNanos: Long
)

data class StepHandle(
    val stepId: String,
    val operationId: String,
    val sequenceNo: Int,
    val stageCode: String,
    val startedAtUtcMs: Long,
    val startedMonotonicNanos: Long
)

data class OperationFilter(
    val operationType: OperationType? = null,
    val sourceModule: SourceModule? = null,
    val status: OperationStatus? = null,
    val statuses: Set<OperationStatus>? = null,
    val searchQuery: String = "",
    val limit: Int = 100
)

data class DiagnosticLogFilter(
    val minLevel: DiagnosticLogLevel? = null,
    val levels: Set<DiagnosticLogLevel>? = null,
    val component: String? = null,
    val sinceUtcMs: Long? = null,
    val includeDebug: Boolean = false,
    val limit: Int = 50,
    val offset: Int = 0
)

/**
 * Central operation lifecycle & diagnostic recorder (OBSERVABILITY_AND_LOGGING spec §4).
 *
 * All writes execute on an IO dispatcher and sanitize inputs via [DiagnosticRedactor].
 * Optional diagnostic write failures never destroy core analysis results; instead they flip
 * the recorder health status to [DiagnosticHealthStatus.DEGRADED].
 */
interface OperationRecorder {
    fun currentHealthStatus(): DiagnosticHealthStatus

    suspend fun startOperation(
        operationType: OperationType,
        sourceModule: SourceModule,
        trigger: OperationTrigger,
        subjectKind: String? = null,
        subjectId: String? = null,
        summaryCode: String = "STARTED",
        summaryText: String = "",
        rulesetVersion: String? = null
    ): OperationHandle

    suspend fun startStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        bytesInput: Long? = null,
        itemsProcessed: Int? = null
    ): StepHandle

    suspend fun completeStep(
        step: StepHandle,
        bytesInput: Long? = null,
        bytesOutput: Long? = null,
        itemsProcessed: Int? = null,
        itemsEmitted: Int? = null,
        details: Map<String, Any?> = emptyMap(),
        overrideDurationMs: Long? = null,
        status: StepStatus = StepStatus.SUCCESS,
        limitCode: String? = null
    )

    suspend fun recordInstantStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        durationMs: Long,
        bytesInput: Long? = null,
        bytesOutput: Long? = null,
        itemsProcessed: Int? = null,
        itemsEmitted: Int? = null,
        details: Map<String, Any?> = emptyMap()
    )

    suspend fun skipStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        reasonCode: String,
        details: Map<String, Any?> = emptyMap()
    )

    suspend fun failStep(
        step: StepHandle,
        errorCode: String,
        errorType: String? = null,
        limitCode: String? = null,
        details: Map<String, Any?> = emptyMap()
    )

    suspend fun cancelStep(
        step: StepHandle,
        details: Map<String, Any?> = emptyMap()
    )

    suspend fun completeOperation(
        handle: OperationHandle,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int = 0,
        checksSkippedCount: Int = 0,
        findingsCount: Int = 0,
        limitsHitCount: Int = 0,
        resultRefKind: String? = null,
        resultRefId: String? = null,
        loggingCompleteness: LoggingCompleteness = LoggingCompleteness.COMPLETE
    )

    suspend fun markOperationPartial(
        handle: OperationHandle,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int = 0,
        checksSkippedCount: Int = 0,
        findingsCount: Int = 0,
        limitsHitCount: Int = 0,
        resultRefKind: String? = null,
        resultRefId: String? = null,
        loggingCompleteness: LoggingCompleteness = LoggingCompleteness.COMPLETE
    )

    suspend fun cancelOperation(
        handle: OperationHandle,
        summaryCode: String = "FS_OPERATION_CANCELLED",
        summaryText: String = "Operation cancelled by user.",
        checksRunCount: Int = 0,
        checksSkippedCount: Int = 0
    )

    suspend fun failOperation(
        handle: OperationHandle,
        errorCode: String,
        summaryText: String,
        checksRunCount: Int = 0,
        checksSkippedCount: Int = 0,
        limitsHitCount: Int = 0,
        throwable: Throwable? = null
    )

    suspend fun log(
        level: DiagnosticLogLevel,
        component: String,
        code: String,
        message: String,
        operationId: String? = null,
        traceId: String? = null,
        throwable: Throwable? = null,
        details: Map<String, Any?> = emptyMap()
    )
}

interface DiagnosticsRepository : OperationRecorder {
    fun observeOperations(filter: OperationFilter = OperationFilter()): Flow<List<OperationRun>>
    fun observeOperationDetail(operationId: String): Flow<OperationDetail?>
    fun observeDiagnosticLogs(filter: DiagnosticLogFilter = DiagnosticLogFilter()): Flow<List<DiagnosticLogEntry>>
    fun observeRecentErrorCount(sinceUtcMs: Long): Flow<Int>
    fun observeTotalOperationCount(): Flow<Int>
    fun observeLastSuccessfulOperation(operationType: OperationType): Flow<OperationRun?>
    fun observeLastFailedOrInterruptedOperation(): Flow<OperationRun?>

    suspend fun getOperationsSince(sinceUtcMs: Long?, limit: Int = 100): List<OperationDetail>
    suspend fun getLogsSince(sinceUtcMs: Long?, includeDebug: Boolean, limit: Int = 200): List<DiagnosticLogEntry>
    suspend fun recoverInterruptedOperations(): Int
    suspend fun runRoomSelfTestProbe(): Boolean
    suspend fun getStorageSummary(): StorageDiagnosticsSummary
    suspend fun pruneExpiredRecords(
        dryRun: Boolean = false,
        operationRetentionDays: Int = 180,
        infoLogRetentionDays: Int = 30,
        warnErrorLogRetentionDays: Int = 90,
        auditLogRetentionDays: Int = 365,
        maxOperationRuns: Int = 500,
        maxDiagnosticLogs: Int = 2000
    ): RetentionCleanupResult
}

interface AuditLogRepository {
    fun observeRecentAuditRecords(limit: Int = 100): Flow<List<AuditLogRecord>>
    suspend fun append(
        actor: String,
        action: String,
        targetKind: String? = null,
        targetId: String? = null,
        details: Map<String, Any?> = emptyMap()
    ): AuditLogRecord
    suspend fun verifyChain(): AuditChainVerification
}

/**
 * Pure domain interface for platform environment info & self-test probes (keeps domain android-free).
 */
interface DiagnosticsPlatformBridge {
    val appVersion: String
    val environmentLabel: String
    val androidVersion: String
    val apiLevel: Int
    val deviceManufacturerModel: String

    fun inspectQuarantineDirectory(): QuarantineDirStatus
    suspend fun runQuarantineIoSelfTest(): Pair<Boolean, String>
    suspend fun runDataStoreSelfTest(): Pair<Boolean, String>
    fun getDatabaseFileSizeBytes(): Long
    suspend fun writeExportFileForShare(fileName: String, content: String): String?
    fun clearCachedExports(): Int = 0
}

data class QuarantineDirStatus(
    val exists: Boolean,
    val writable: Boolean,
    val fileCount: Int,
    val totalBytes: Long
)

/**
 * No-op fallback recorder used only in unit tests that do not construct a Room diagnostics DB.
 */
object NoOpOperationRecorder : OperationRecorder {
    override fun currentHealthStatus(): DiagnosticHealthStatus = DiagnosticHealthStatus.UNAVAILABLE

    override suspend fun startOperation(
        operationType: OperationType,
        sourceModule: SourceModule,
        trigger: OperationTrigger,
        subjectKind: String?,
        subjectId: String?,
        summaryCode: String,
        summaryText: String,
        rulesetVersion: String?
    ): OperationHandle = OperationHandle("noop", "noop", System.currentTimeMillis(), System.nanoTime())

    override suspend fun startStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        bytesInput: Long?,
        itemsProcessed: Int?
    ): StepHandle = StepHandle("noop-step", handle.operationId, 0, stageCode, System.currentTimeMillis(), System.nanoTime())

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
    ) = Unit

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
    ) = Unit

    override suspend fun skipStep(
        handle: OperationHandle,
        stageCode: String,
        stageLabel: String,
        reasonCode: String,
        details: Map<String, Any?>
    ) = Unit

    override suspend fun failStep(
        step: StepHandle,
        errorCode: String,
        errorType: String?,
        limitCode: String?,
        details: Map<String, Any?>
    ) = Unit

    override suspend fun cancelStep(step: StepHandle, details: Map<String, Any?>) = Unit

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
    ) = Unit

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
    ) = Unit

    override suspend fun cancelOperation(
        handle: OperationHandle,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int
    ) = Unit

    override suspend fun failOperation(
        handle: OperationHandle,
        errorCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int,
        limitsHitCount: Int,
        throwable: Throwable?
    ) = Unit

    override suspend fun log(
        level: DiagnosticLogLevel,
        component: String,
        code: String,
        message: String,
        operationId: String?,
        traceId: String?,
        throwable: Throwable?,
        details: Map<String, Any?>
    ) = Unit
}
