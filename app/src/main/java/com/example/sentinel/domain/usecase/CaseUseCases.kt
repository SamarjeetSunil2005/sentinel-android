package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.CaseRepository
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.engine.cases.CaseEvidenceDraft
import com.example.sentinel.engine.cases.CaseExportFormat
import com.example.sentinel.engine.cases.CaseExportResult
import com.example.sentinel.engine.cases.CaseItemKind
import com.example.sentinel.engine.cases.CaseReportExporter
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.network.DnsObservationRecord
import com.example.sentinel.engine.url.UrlScanRecord
import kotlinx.coroutines.withContext

/**
 * Exports a redacted Investigation Case Report (JSON, Markdown, or XSS-safe static HTML)
 * into the app's private cache export directory covered by Complete Wipe.
 */
class ExportCaseReportUseCase(
    private val caseRepository: CaseRepository,
    private val platformBridge: DiagnosticsPlatformBridge,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder,
    private val auditLogRepository: AuditLogRepository? = null
) {
    suspend operator fun invoke(
        caseId: String,
        format: CaseExportFormat
    ): Outcome<CaseExportResult> = withContext(dispatchers.io) {
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.CASE_MANAGEMENT,
            sourceModule = SourceModule.CASE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "CASE",
            subjectId = caseId,
            summaryCode = "CASE_EXPORT_STARTED",
            summaryText = "Exporting investigation case report as ${format.displayLabel}."
        )

        val detail = caseRepository.getCaseDetail(caseId)
        if (detail == null) {
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = "CASE_NOT_FOUND",
                summaryText = "Case record not found for export."
            )
            return@withContext Outcome.Failure(DomainError.StorageUnavailable("Case not found."))
        }

        val now = clock.nowUtcMs()
        val renderStep = operationRecorder.startStep(
            handle = opHandle,
            stageCode = "CASE_REPORT_RENDER",
            stageLabel = "Render ${format.displayLabel} report"
        )
        val content = CaseReportExporter.export(
            detail = detail,
            format = format,
            exportedAtUtcMs = now,
            appVersion = platformBridge.appVersion
        )
        operationRecorder.completeStep(
            step = renderStep,
            status = StepStatus.SUCCESS,
            bytesOutput = content.toByteArray(Charsets.UTF_8).size.toLong(),
            itemsEmitted = detail.items.size + detail.notes.size
        )

        val fileName = CaseReportExporter.suggestedFileName(caseId, format, now)
        val writeStep = operationRecorder.startStep(
            handle = opHandle,
            stageCode = "CASE_REPORT_WRITE",
            stageLabel = "Write shareable report file"
        )
        val shareUri = platformBridge.writeExportFileForShare(fileName, content)
        operationRecorder.completeStep(
            step = writeStep,
            status = if (shareUri != null) StepStatus.SUCCESS else StepStatus.PARTIAL,
            details = mapOf("fileName" to fileName, "shareUriReady" to (shareUri != null))
        )

        operationRecorder.completeOperation(
            handle = opHandle,
            summaryCode = "CASE_EXPORT_COMPLETED",
            summaryText = "Case report exported (${format.displayLabel}, ${detail.items.size} evidence items).",
            checksRunCount = 2,
            findingsCount = detail.items.size,
            resultRefKind = "CASE",
            resultRefId = caseId
        )
        auditLogRepository?.append(
            actor = "USER",
            action = "CASE_REPORT_EXPORTED",
            targetKind = "CASE",
            targetId = caseId,
            details = mapOf(
                "format" to format.name,
                "itemCount" to detail.items.size,
                "noteCount" to detail.notes.size
            )
        )

        Outcome.Success(
            CaseExportResult(
                caseId = caseId,
                format = format,
                fileName = fileName,
                shareUriString = shareUri,
                content = content
            )
        )
    }
}

/**
 * Pure-domain builders creating redacted [CaseEvidenceDraft] values from existing SENTINEL records.
 */
object CaseEvidenceDraftFactory {

    fun fromFileAnalysis(record: FileAnalysisRecord): CaseEvidenceDraft {
        val fileName = record.sample.firstOriginalName ?: "Unnamed file"
        val severity = record.findings.maxByOrNull { it.severity.rank }?.severity
            ?: when (record.verdict) {
                Verdict.KNOWN_MALICIOUS, Verdict.LIKELY_MALICIOUS -> Severity.HIGH
                Verdict.SUSPICIOUS -> Severity.MEDIUM
                Verdict.UNDETERMINED -> Severity.LOW
                Verdict.NOT_FLAGGED -> Severity.INFO
            }
        val formatLabel = record.sample.detectedType.name
        val summary = if (record.findings.isEmpty()) {
            "Static check completed ($formatLabel); no notable flags recorded."
        } else {
            "${record.findings.size} finding(s) recorded during static inspection ($formatLabel)."
        }
        val meta = linkedMapOf(
            "sha256" to record.sample.sha256,
            "detected_format" to formatLabel,
            "size_bytes" to record.sample.sizeBytes.toString(),
            "findings_count" to record.findings.size.toString()
        )
        record.sample.declaredMime?.takeIf { it.isNotBlank() }?.let { meta["declared_mime"] = it }
        return CaseEvidenceDraft(
            itemKind = CaseItemKind.FILE_ANALYSIS,
            itemId = record.id,
            title = fileName,
            verdictLabel = verdictDisplayLabel(record.verdict),
            severity = severity,
            summaryText = summary,
            observedAtUtcMs = record.completedAtUtcMs ?: record.startedAtUtcMs,
            metadata = meta
        )
    }

    fun fromUrlScan(record: UrlScanRecord): CaseEvidenceDraft {
        val severity = record.findings.maxByOrNull { it.severity.rank }?.severity
            ?: when (record.verdict) {
                Verdict.KNOWN_MALICIOUS, Verdict.LIKELY_MALICIOUS -> Severity.HIGH
                Verdict.SUSPICIOUS -> Severity.MEDIUM
                Verdict.UNDETERMINED -> Severity.LOW
                Verdict.NOT_FLAGGED -> Severity.INFO
            }
        val host = record.displayHost.ifBlank { record.host.ifBlank { record.normalizedUrl } }
        val meta = linkedMapOf(
            "host" to host,
            "scheme" to record.scheme,
            "source" to record.source.name,
            "normalized_url" to record.normalizedUrl,
            "findings_count" to record.findings.size.toString()
        )
        record.safeFetchSummary?.finalUrl?.takeIf { it.isNotBlank() }?.let { meta["final_url"] = it }
        return CaseEvidenceDraft(
            itemKind = CaseItemKind.URL_SCAN,
            itemId = record.id,
            title = "Link: $host",
            verdictLabel = verdictDisplayLabel(record.verdict),
            severity = severity,
            summaryText = if (record.findings.isEmpty()) {
                "Offline URL inspection found no notable link warnings."
            } else {
                "${record.findings.size} link indicator(s) flagged for $host."
            },
            observedAtUtcMs = record.scannedAtUtcMs,
            metadata = meta
        )
    }

    fun fromDeviceAudit(record: DeviceAuditRecord): CaseEvidenceDraft {
        val topSeverity = record.findings.maxByOrNull { it.severity.rank }?.severity ?: Severity.INFO
        val userCount = record.apps.count { !it.isSystemApp }
        val meta = linkedMapOf(
            "apps_visible" to record.apps.size.toString(),
            "user_apps" to userCount.toString(),
            "completeness" to record.completeness.name,
            "findings_count" to record.findings.size.toString(),
            "android_version" to record.androidVersion
        )
        return CaseEvidenceDraft(
            itemKind = CaseItemKind.DEVICE_AUDIT,
            itemId = record.id,
            title = "Device security audit",
            verdictLabel = if (record.findings.isEmpty()) "No items flagged" else "${record.findings.size} item(s) to review",
            severity = topSeverity,
            summaryText = "Inspected ${record.apps.size} visible app(s) (${record.completeness.name.lowercase()} visibility).",
            observedAtUtcMs = record.completedAtUtcMs,
            metadata = meta
        )
    }

    fun fromDnsObservation(obs: DnsObservationRecord): CaseEvidenceDraft {
        val severity = if (obs.action.name.contains("BLOCK", ignoreCase = true)) Severity.MEDIUM else Severity.INFO
        val meta = linkedMapOf(
            "domain" to obs.domain,
            "action" to obs.action.name,
            "mode" to obs.modeLabel
        )
        obs.matchedRule?.takeIf { it.isNotBlank() }?.let { meta["matched_rule"] = it }
        return CaseEvidenceDraft(
            itemKind = CaseItemKind.DNS_OBSERVATION,
            itemId = obs.id,
            title = "DNS: ${obs.domain}",
            verdictLabel = obs.action.name,
            severity = severity,
            summaryText = "Observed domain ${obs.domain} (${obs.action.name}, ${obs.modeLabel}).",
            observedAtUtcMs = obs.observedAtUtcMs,
            metadata = meta
        )
    }

    fun fromSecurityEvent(event: SecurityEvent): CaseEvidenceDraft {
        val meta = linkedMapOf(
            "source_module" to event.sourceModule.name,
            "event_type" to event.type,
            "alert_state" to event.alertState.name
        )
        event.entityKind?.let { meta["entity_kind"] = it }
        event.entityRef?.let { meta["entity_ref"] = it }
        return CaseEvidenceDraft(
            itemKind = CaseItemKind.SECURITY_EVENT,
            itemId = event.id,
            title = "${event.sourceModule.name} activity event",
            verdictLabel = event.severity.name,
            severity = event.severity,
            summaryText = event.summary,
            observedAtUtcMs = event.occurredAtUtcMs,
            metadata = meta
        )
    }

    private fun verdictDisplayLabel(verdict: Verdict): String = when (verdict) {
        Verdict.NOT_FLAGGED -> "No issues found"
        Verdict.SUSPICIOUS -> "Needs review"
        Verdict.LIKELY_MALICIOUS -> "High concern"
        Verdict.KNOWN_MALICIOUS -> "Known threat"
        Verdict.UNDETERMINED -> "Inconclusive"
    }
}
