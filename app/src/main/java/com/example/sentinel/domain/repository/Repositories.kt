package com.example.sentinel.domain.repository

import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.WipeReport
import com.example.sentinel.engine.file.ExtractedIoc
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.CaseSummary
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.ThemePreference
import kotlinx.coroutines.flow.Flow

interface FileAnalysisRepository {
    fun observeRecentAnalyses(limit: Int = 50): Flow<List<FileAnalysisRecord>>
    fun observeAnalysisById(analysisId: String): Flow<FileAnalysisRecord?>
    fun observeSampleCount(): Flow<Int>
    fun observeAnalysisTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = kotlinx.coroutines.flow.flowOf(emptyList())
    suspend fun saveAnalysisBundle(
        record: FileAnalysisRecord,
        securityEvent: SecurityEvent
    )
    suspend fun recordExtractedIndicators(
        analysisId: String,
        iocs: List<ExtractedIoc>,
        observedAtUtcMs: Long
    ) {}
    suspend fun saveDeepApkAnalysisResult(
        analysisId: String,
        updatedRecord: FileAnalysisRecord,
        newFindings: List<com.example.sentinel.engine.model.Finding>,
        securityEvent: SecurityEvent?
    ) {}
    suspend fun recordApkDeepIndicators(
        analysisId: String,
        packageName: String?,
        signerSha256Digests: List<String>,
        extractedIocs: List<ExtractedIoc>,
        observedAtUtcMs: Long
    ) {}
    suspend fun getSampleStoredPath(sampleId: String): String?
    suspend fun clearQuarantineCopy(sampleId: String) {}
    suspend fun deleteSampleAndAnalyses(sampleId: String)
}

interface EventRepository {
    fun observeRecentEvents(limit: Int = 25): Flow<List<SecurityEvent>>
    fun observeOpenAlertCount(): Flow<Int>
    fun observeOpenAlerts(): Flow<List<SecurityEvent>> = kotlinx.coroutines.flow.flowOf(emptyList())
    fun observeAlertTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = kotlinx.coroutines.flow.flowOf(emptyList())
    suspend fun recordEvent(event: SecurityEvent, evidenceRefKind: String?, evidenceRefId: String?)
    suspend fun updateAlertState(eventId: String, state: AlertState)
}

interface CaseRepository {
    fun observeCases(): Flow<List<CaseSummary>>
    fun observeOpenCaseCount(): Flow<Int>

    fun observeCaseDetail(caseId: String): Flow<com.example.sentinel.engine.cases.CaseDetailRecord?> =
        kotlinx.coroutines.flow.flowOf(null)

    suspend fun getCaseDetail(caseId: String): com.example.sentinel.engine.cases.CaseDetailRecord? = null

    suspend fun createCase(
        title: String,
        severity: com.example.sentinel.engine.model.Severity = com.example.sentinel.engine.model.Severity.MEDIUM,
        summary: String? = null,
        initialItem: com.example.sentinel.engine.cases.CaseEvidenceDraft? = null
    ): com.example.sentinel.core.common.Outcome<CaseSummary> =
        com.example.sentinel.core.common.Outcome.Failure(
            com.example.sentinel.core.common.DomainError.StorageUnavailable("Case creation unavailable.")
        )

    suspend fun attachItemToCase(
        caseId: String,
        draft: com.example.sentinel.engine.cases.CaseEvidenceDraft
    ): com.example.sentinel.core.common.Outcome<com.example.sentinel.engine.cases.CaseAttachmentResult> =
        com.example.sentinel.core.common.Outcome.Failure(
            com.example.sentinel.core.common.DomainError.StorageUnavailable("Case attachment unavailable.")
        )

    suspend fun removeItemFromCase(
        caseId: String,
        caseItemId: Long
    ): com.example.sentinel.core.common.Outcome<Boolean> =
        com.example.sentinel.core.common.Outcome.Failure(
            com.example.sentinel.core.common.DomainError.StorageUnavailable("Case item removal unavailable.")
        )

    suspend fun appendNote(
        caseId: String,
        body: String,
        supersedesNoteId: Long? = null
    ): com.example.sentinel.core.common.Outcome<com.example.sentinel.engine.cases.CaseNoteRecord> =
        com.example.sentinel.core.common.Outcome.Failure(
            com.example.sentinel.core.common.DomainError.StorageUnavailable("Case notes unavailable.")
        )

    suspend fun updateCaseStatus(
        caseId: String,
        newStatus: com.example.sentinel.engine.model.CaseStatus
    ): com.example.sentinel.core.common.Outcome<CaseSummary> =
        com.example.sentinel.core.common.Outcome.Failure(
            com.example.sentinel.core.common.DomainError.StorageUnavailable("Case status update unavailable.")
        )

    suspend fun updateCaseDetails(
        caseId: String,
        title: String,
        severity: com.example.sentinel.engine.model.Severity,
        summary: String?
    ): com.example.sentinel.core.common.Outcome<CaseSummary> =
        com.example.sentinel.core.common.Outcome.Failure(
            com.example.sentinel.core.common.DomainError.StorageUnavailable("Case details update unavailable.")
        )

    suspend fun deleteCase(caseId: String): com.example.sentinel.core.common.Outcome<Boolean> =
        com.example.sentinel.core.common.Outcome.Failure(
            com.example.sentinel.core.common.DomainError.StorageUnavailable("Case deletion unavailable.")
        )
}

interface SettingsRepository {
    val settings: Flow<AppSettings>
    suspend fun setImportCapMiB(capMiB: Int)
    suspend fun setQuarantineRetentionDays(days: Int)
    suspend fun setThemePreference(preference: ThemePreference)
    suspend fun setDebugLoggingEnabled(enabled: Boolean) {}
    suspend fun setDynamicColorEnabled(enabled: Boolean) {}
    suspend fun runDiagnosticProbe(): Boolean = true
    suspend fun resetToDefaults()
}

interface MaintenanceRepository {
    suspend fun wipeAllLocalData(): WipeReport
}
