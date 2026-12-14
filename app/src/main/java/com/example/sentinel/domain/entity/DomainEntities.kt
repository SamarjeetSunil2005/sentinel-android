package com.example.sentinel.domain.entity

import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.file.ApkDeepAnalysisReport
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.LayeredFileClassification
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.device.DeviceAuditSummary
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict

data class FileSample(
    val id: String,
    val sha256: String,
    val sha1: String,
    val md5: String,
    val sizeBytes: Long,
    val detectedType: FileType,
    val signatureLabel: String,
    val magicHexPreview: String,
    val detectionConfidence: Confidence,
    val declaredMime: String?,
    val firstOriginalName: String?,
    val origin: String,
    val importedAtUtcMs: Long,
    val storedPath: String?,
    val storedUntilUtcMs: Long?,
    val pinned: Boolean
)

data class FileAnalysisRecord(
    val id: String,
    val sample: FileSample,
    val startedAtUtcMs: Long,
    val completedAtUtcMs: Long?,
    val status: AnalysisStatus,
    val verdict: Verdict,
    val isolationMode: IsolationMode,
    val engineVersion: String,
    val rulesetVersion: String,
    val checksRun: List<String>,
    val checksNotRun: List<String>,
    val limitsHit: List<LimitHit>,
    val findings: List<Finding>,
    val stageTimingsMs: Map<String, Long> = emptyMap(),
    val layeredClassification: LayeredFileClassification? = null,
    val apkDeepReport: ApkDeepAnalysisReport? = null
) {
    fun effectiveLayeredClassification(): LayeredFileClassification =
        apkDeepReport?.layeredClassification
            ?: layeredClassification
            ?: LayeredFileClassification.fromGenericScan(
                detectedType = sample.detectedType,
                originalFileName = sample.firstOriginalName,
                declaredMime = sample.declaredMime
            )
}

data class AppSettings(
    val importCapMiB: Int = ResourceBudget.DEFAULT_IMPORT_CAP_MIB,
    val quarantineRetentionDays: Int = DEFAULT_QUARANTINE_RETENTION_DAYS,
    val themePreference: ThemePreference = ThemePreference.DARK,
    val debugLoggingEnabled: Boolean = false,
    val dynamicColorEnabled: Boolean = false
) {
    companion object {
        const val DEFAULT_QUARANTINE_RETENTION_DAYS = 7
        const val MIN_QUARANTINE_RETENTION_DAYS = 1
        const val MAX_QUARANTINE_RETENTION_DAYS = 30
    }
}

enum class ActionableAlertTargetKind {
    FILE_ANALYSIS,
    DEVICE_AUDIT,
    URL_SCAN,
    NETWORK_POLICY,
    ACTIVITY_ALERTS
}

data class ActionableAlertItem(
    val id: String,
    val module: com.example.sentinel.engine.model.SourceModule,
    val title: String,
    val detail: String,
    val severity: com.example.sentinel.engine.model.Severity,
    val occurredAtUtcMs: Long,
    val targetKind: ActionableAlertTargetKind,
    val targetId: String? = null
)

enum class FileDeletionScope {
    TEMPORARY_FILE_ONLY,
    ANALYSIS_HISTORY_ONLY,
    FILE_AND_HISTORY
}

data class FileDeletionResult(
    val scope: FileDeletionScope,
    val temporaryFileRemoved: Boolean,
    val analysisHistoryRemoved: Boolean,
    val userMessage: String
)

data class DashboardSummary(
    val analyzedFileCount: Int,
    val openAlertCount: Int,
    val openCaseCount: Int,
    val recentEvents: List<SecurityEvent>,
    val latestFileAnalysis: FileAnalysisRecord?,
    val capabilities: List<CapabilityStatus>,
    val recentFileAnalyses: List<FileAnalysisRecord> = emptyList(),
    val latestDeviceAudit: DeviceAuditSummary? = null,
    val deviceAuditCount: Int = 0,
    val urlScanCount: Int = 0,
    val unresolvedFileFindings: List<ActionableAlertItem> = emptyList(),
    val unresolvedDeviceFindings: List<ActionableAlertItem> = emptyList(),
    val unresolvedLinkFindings: List<ActionableAlertItem> = emptyList()
) {
    val allUnresolvedFindings: List<ActionableAlertItem>
        get() = (unresolvedFileFindings + unresolvedDeviceFindings + unresolvedLinkFindings)
            .sortedWith(
                compareByDescending<ActionableAlertItem> { it.severity.rank }
                    .thenByDescending { it.occurredAtUtcMs }
            )

    val primaryActionableFinding: ActionableAlertItem?
        get() = allUnresolvedFindings.firstOrNull()
}

data class FileImportTelemetry(
    val sourceOpenDurationMs: Long = 0L,
    val metadataReadDurationMs: Long = 0L,
    val importLimitCheckDurationMs: Long = 0L,
    val quarantineCopyDurationMs: Long = 0L,
    val sha256DurationMs: Long = 0L,
    val sha1DurationMs: Long = 0L,
    val md5DurationMs: Long = 0L
)

data class ImportedSampleData(
    val quarantineRelativePath: String,
    val originalFileName: String?,
    val declaredMime: String?,
    val sizeBytes: Long,
    val sha256: String,
    val sha1: String,
    val md5: String,
    val headerBytes: ByteArray,
    val importTelemetry: FileImportTelemetry? = null
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ImportedSampleData) return false
        return quarantineRelativePath == other.quarantineRelativePath &&
            originalFileName == other.originalFileName &&
            declaredMime == other.declaredMime &&
            sizeBytes == other.sizeBytes &&
            sha256 == other.sha256 &&
            sha1 == other.sha1 &&
            md5 == other.md5 &&
            headerBytes.contentEquals(other.headerBytes) &&
            importTelemetry == other.importTelemetry
    }

    override fun hashCode(): Int {
        var result = quarantineRelativePath.hashCode()
        result = 31 * result + (originalFileName?.hashCode() ?: 0)
        result = 31 * result + (declaredMime?.hashCode() ?: 0)
        result = 31 * result + sizeBytes.hashCode()
        result = 31 * result + sha256.hashCode()
        result = 31 * result + sha1.hashCode()
        result = 31 * result + md5.hashCode()
        result = 31 * result + headerBytes.contentHashCode()
        result = 31 * result + (importTelemetry?.hashCode() ?: 0)
        return result
    }
}

data class ImportProgress(
    val stageLabel: String,
    val bytesProcessed: Long,
    val totalBytesKnown: Long?
)

data class WipeReport(
    val quarantineFilesDeleted: Int,
    val databaseCleared: Boolean,
    val settingsReset: Boolean
)
