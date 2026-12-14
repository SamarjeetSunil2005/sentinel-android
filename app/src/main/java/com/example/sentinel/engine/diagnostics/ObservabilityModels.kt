package com.example.sentinel.engine.diagnostics

import com.example.sentinel.engine.model.SourceModule

enum class OperationType(val displayLabel: String) {
    FILE_ANALYSIS("File check"),
    BATCH_FILE_SCAN("Batch file scan"),
    APK_DEEP_ANALYSIS("Isolated APK deep inspection"),
    FILE_WORKBENCH("File static workbench"),
    DEVICE_AUDIT("Device security audit"),
    URL_ANALYSIS("Link check"),
    QR_ANALYSIS("QR inspection"),
    NETWATCH_OVERVIEW("Network overview"),
    NETWATCH_POLICY("DNS policy check"),
    NETWATCH_SESSION("Network monitoring session"),
    INTEL_LOOKUP("Threat intel lookup"),
    SELF_TEST("Diagnostic self-test"),
    RETENTION_CLEANUP("Retention cleanup"),
    CASE_MANAGEMENT("Case management"),
    WATCHLIST_VERIFY("Integrity watchlist check"),
    REPORT_EXPORT("Diagnostic export"),
    DATA_WIPE("Local data wipe")
}

enum class OperationTrigger {
    USER_ACTION,
    BACKGROUND_WORK,
    SYSTEM_RECOVERY,
    SELF_TEST
}

enum class OperationStatus {
    PENDING,
    RUNNING,
    SUCCESS,
    PARTIAL,
    FAILED,
    CANCELLED,
    INTERRUPTED;

    val isTerminal: Boolean
        get() = this != PENDING && this != RUNNING
}

enum class StepStatus {
    STARTED,
    SUCCESS,
    SKIPPED,
    PARTIAL,
    FAILED,
    CANCELLED
}

enum class LoggingCompleteness {
    COMPLETE,
    PARTIAL,
    DEGRADED
}

enum class DiagnosticLogLevel(val rank: Int) {
    DEBUG(0),
    INFO(1),
    WARN(2),
    ERROR(3)
}

enum class DiagnosticHealthStatus {
    HEALTHY,
    DEGRADED,
    UNAVAILABLE
}

enum class SelfTestCheckStatus {
    PASS,
    WARN,
    FAIL,
    NOT_TESTED,
    UNAVAILABLE
}

enum class AuditChainStatus {
    VALID,
    BROKEN,
    EMPTY,
    UNAVAILABLE
}

enum class DiagnosticExportFormat(val extension: String, val mimeType: String) {
    TXT("txt", "text/plain"),
    JSON("json", "application/json")
}

data class OperationRun(
    val id: String,
    val traceId: String,
    val operationType: OperationType,
    val sourceModule: SourceModule,
    val trigger: OperationTrigger,
    val subjectKind: String? = null,
    val subjectId: String? = null,
    val startedAtUtcMs: Long,
    val finishedAtUtcMs: Long? = null,
    val durationMs: Long? = null,
    val status: OperationStatus,
    val summaryCode: String,
    val summaryText: String,
    val appVersion: String,
    val engineVersion: String,
    val rulesetVersion: String? = null,
    val environment: String,
    val checksRunCount: Int = 0,
    val checksSkippedCount: Int = 0,
    val findingsCount: Int = 0,
    val limitsHitCount: Int = 0,
    val resultRefKind: String? = null,
    val resultRefId: String? = null,
    val loggingCompleteness: LoggingCompleteness = LoggingCompleteness.COMPLETE
)

data class OperationStep(
    val id: String,
    val operationId: String,
    val sequenceNo: Int,
    val stageCode: String,
    val stageLabel: String,
    val status: StepStatus,
    val startedAtUtcMs: Long,
    val finishedAtUtcMs: Long? = null,
    val durationMs: Long? = null,
    val bytesInput: Long? = null,
    val bytesOutput: Long? = null,
    val itemsProcessed: Int? = null,
    val itemsEmitted: Int? = null,
    val skipReasonCode: String? = null,
    val limitCode: String? = null,
    val errorCode: String? = null,
    val errorType: String? = null,
    val detailsJson: String? = null
)

data class OperationDetail(
    val run: OperationRun,
    val steps: List<OperationStep>,
    val relatedLogs: List<DiagnosticLogEntry>
)

data class DiagnosticLogEntry(
    val id: String,
    val atUtcMs: Long,
    val level: DiagnosticLogLevel,
    val component: String,
    val code: String,
    val message: String,
    val operationId: String? = null,
    val traceId: String? = null,
    val exceptionType: String? = null,
    val stackSummary: String? = null,
    val detailsJson: String? = null
)

data class AuditLogRecord(
    val id: Long = 0L,
    val atUtcMs: Long,
    val actor: String,
    val action: String,
    val targetKind: String?,
    val targetId: String?,
    val detailJson: String?,
    val prevHash: String,
    val hash: String
)

data class AuditChainVerification(
    val status: AuditChainStatus,
    val checkedCount: Int,
    val firstBrokenRecordId: Long? = null,
    val expectedHash: String? = null,
    val actualHash: String? = null,
    val verifiedAtUtcMs: Long,
    val detail: String
)

data class SelfTestCheckResult(
    val checkCode: String,
    val title: String,
    val module: SourceModule,
    val status: SelfTestCheckStatus,
    val startedAtUtcMs: Long,
    val completedAtUtcMs: Long,
    val durationMs: Long,
    val details: String,
    val remediationHint: String? = null,
    val expectedResult: String? = null,
    val actualResult: String? = null,
    val testDataId: String? = null,
    val environment: String? = null,
    val errorCode: String? = null
)

data class SelfTestReport(
    val operationId: String,
    val startedAtUtcMs: Long,
    val completedAtUtcMs: Long,
    val totalDurationMs: Long,
    val checks: List<SelfTestCheckResult>
) {
    val passedCount: Int get() = checks.count { it.status == SelfTestCheckStatus.PASS }
    val warnCount: Int get() = checks.count { it.status == SelfTestCheckStatus.WARN }
    val failCount: Int get() = checks.count { it.status == SelfTestCheckStatus.FAIL }
    val notTestedCount: Int get() = checks.count {
        it.status == SelfTestCheckStatus.NOT_TESTED || it.status == SelfTestCheckStatus.UNAVAILABLE
    }

    val derivedStatus: SelfTestCheckStatus
        get() = when {
            checks.isEmpty() -> SelfTestCheckStatus.NOT_TESTED
            failCount > 0 -> SelfTestCheckStatus.FAIL
            warnCount > 0 -> SelfTestCheckStatus.WARN
            passedCount > 0 -> SelfTestCheckStatus.PASS
            else -> SelfTestCheckStatus.NOT_TESTED
        }
}

data class DiagnosticExportOptions(
    val format: DiagnosticExportFormat = DiagnosticExportFormat.TXT,
    val timeRangeHours: Int? = 24 * 7, // null = all available within bounds
    val includeDeviceDetails: Boolean = false,
    val includeFilenames: Boolean = false,
    val includeFullHashes: Boolean = false
)

data class DiagnosticExportBundle(
    val schemaVersion: String,
    val format: DiagnosticExportFormat,
    val generatedAtUtcMs: Long,
    val fileName: String,
    val content: String,
    val includedOperationCount: Int,
    val includedLogCount: Int,
    val redactedCategories: List<String>,
    val includedCategories: List<String>
)

data class RetentionCleanupResult(
    val ranAtUtcMs: Long,
    val operationRunsPruned: Int,
    val diagnosticLogsPruned: Int,
    val auditLogsPruned: Int,
    val expiredQuarantineFilesDeleted: Int,
    val failedDeletions: Int,
    val pinnedItemsPreserved: Int,
    val dryRun: Boolean = false
)

data class StorageDiagnosticsSummary(
    val databaseOpen: Boolean,
    val schemaVersion: Int,
    val operationRunCount: Int,
    val operationStepCount: Int,
    val diagnosticLogCount: Int,
    val auditLogCount: Int,
    val quarantineFileCount: Int,
    val quarantineBytes: Long,
    val quarantineDirWritable: Boolean,
    val databaseBytes: Long
)
