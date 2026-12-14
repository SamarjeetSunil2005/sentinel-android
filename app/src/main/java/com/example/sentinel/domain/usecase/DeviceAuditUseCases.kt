package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.DevicePackageInspector
import com.example.sentinel.domain.repository.DeviceAuditRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.device.DeviceAuditSummary
import com.example.sentinel.engine.device.DeviceSecurityAnalyzer
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.device.PostureCheckState
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.SentinelEngineInfo
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

class RunDeviceAuditUseCase(
    private val inspector: DevicePackageInspector,
    private val repository: DeviceAuditRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    suspend operator fun invoke(): Outcome<DeviceAuditRecord> = withContext(dispatchers.io) {
        val startedAt = clock.nowUtcMs()
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.DEVICE_AUDIT,
            sourceModule = SourceModule.DEVICE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "DEVICE_AUDIT",
            summaryCode = "DEVICE_AUDIT_STARTED",
            summaryText = "Device security audit started."
        )
        try {
            val prevStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "LOAD_PREVIOUS_AUDIT",
                stageLabel = "Load previous audit baseline"
            )
            val previousAudit = repository.getLatestAudit()
            operationRecorder.completeStep(
                step = prevStep,
                itemsProcessed = if (previousAudit != null) 1 else 0
            )

            val inspectStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "PACKAGE_AND_POSTURE_INSPECTION",
                stageLabel = "Inspect launcher-visible apps and posture"
            )
            val inspection = inspector.inspectDevice()
            val unobservableCount = inspection.postureChecks.count { it.state == PostureCheckState.UNOBSERVABLE }
            operationRecorder.completeStep(
                step = inspectStep,
                itemsProcessed = inspection.apps.size,
                details = mapOf(
                    "completeness" to inspection.completeness.name,
                    "visibleAppsCount" to inspection.apps.size,
                    "postureChecksCount" to inspection.postureChecks.size,
                    "unobservableChecksCount" to unobservableCount
                )
            )
            if (inspection.completeness == InventoryCompleteness.PARTIAL) {
                operationRecorder.skipStep(
                    handle = opHandle,
                    stageCode = "FULL_PACKAGE_VISIBILITY",
                    stageLabel = "Non-launcher package inventory",
                    reasonCode = DiagnosticErrorCatalog.DEVICE_PACKAGE_VISIBILITY_PARTIAL,
                    details = mapOf("apiLevel" to inspection.apiLevel)
                )
            }
            if (unobservableCount > 0) {
                operationRecorder.skipStep(
                    handle = opHandle,
                    stageCode = "PRIVILEGED_POSTURE_CHECKS",
                    stageLabel = "Privileged OS posture settings",
                    reasonCode = DiagnosticErrorCatalog.DEVICE_CHECK_UNOBSERVABLE,
                    details = mapOf("unobservableCount" to unobservableCount)
                )
            }

            val evalStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "DEVICE_RISK_EVALUATION",
                stageLabel = "Evaluate app permissions and baseline diff"
            )
            val evaluation = withContext(dispatchers.default) {
                DeviceSecurityAnalyzer.evaluate(
                    input = inspection,
                    previousAudit = previousAudit
                )
            }
            operationRecorder.completeStep(
                step = evalStep,
                itemsProcessed = inspection.apps.size,
                itemsEmitted = evaluation.findings.size
            )

            val completedAt = clock.nowUtcMs()
            val auditId = Ulid.generate(completedAt)

            val findings = evaluation.findings.map { draft ->
                Finding(
                    id = Ulid.generate(completedAt),
                    code = draft.code,
                    catalogVersion = SentinelEngineInfo.CATALOG_VERSION,
                    module = SourceModule.DEVICE,
                    subjectKind = "DEVICE_AUDIT",
                    subjectId = auditId,
                    category = draft.category,
                    evidenceClass = draft.evidenceClass,
                    title = draft.title,
                    explanation = draft.explanation,
                    severity = draft.severity,
                    confidence = draft.confidence,
                    params = draft.params,
                    evidence = draft.evidence,
                    ruleId = draft.ruleId,
                    engineVersion = SentinelEngineInfo.ENGINE_VERSION,
                    createdAtUtcMs = completedAt
                )
            }

            val record = DeviceAuditRecord(
                id = auditId,
                startedAtUtcMs = startedAt,
                completedAtUtcMs = completedAt,
                completeness = inspection.completeness,
                completenessReason = inspection.completenessReason,
                androidVersion = inspection.androidVersion,
                apiLevel = inspection.apiLevel,
                securityPatch = inspection.securityPatch,
                screenLockSecure = inspection.screenLockSecure,
                biometricStatus = inspection.biometricStatus,
                postureChecks = inspection.postureChecks,
                apps = inspection.apps,
                findings = findings,
                diff = evaluation.diff
            )

            val highestSeverity = findings.maxByOrNull { it.severity.rank }?.severity ?: Severity.INFO
            val attentionCount = record.attentionFindingCount
            val affectedApps = record.affectedAppsCount
            val findingsSummaryPhrase = when {
                findings.isEmpty() -> "0 findings"
                affectedApps > 0 -> "${findings.size} finding(s) across $affectedApps app(s) ($attentionCount requiring attention)"
                else -> "${findings.size} finding(s) ($attentionCount requiring attention)"
            }
            val event = SecurityEvent(
                id = Ulid.generate(completedAt),
                type = if (attentionCount > 0) "DEVICE_AUDIT_FINDINGS" else "DEVICE_AUDIT_COMPLETE",
                sourceModule = SourceModule.DEVICE,
                occurredAtUtcMs = completedAt,
                lastOccurredAtUtcMs = completedAt,
                recordedAtUtcMs = completedAt,
                occurrenceCount = 1,
                severity = highestSeverity,
                confidence = Confidence.HIGH,
                summary = "Device check reviewed ${record.apps.size} app(s) · $findingsSummaryPhrase",
                entityKind = "DEVICE_AUDIT",
                entityRef = auditId,
                mode = EventMode.MANUAL,
                alertState = if (attentionCount > 0) AlertState.OPEN else AlertState.NONE,
                dedupeKey = null
            )

            val saveStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "ROOM_PERSISTENCE",
                stageLabel = "Save device audit to Room"
            )
            repository.saveAuditBundle(record = record, securityEvent = event)
            operationRecorder.completeStep(
                step = saveStep,
                itemsEmitted = 1 + findings.size
            )

            val checksRun = inspection.postureChecks.count { it.state != PostureCheckState.UNOBSERVABLE } + 1
            val checksSkipped = unobservableCount + if (inspection.completeness == InventoryCompleteness.PARTIAL) 1 else 0
            val summaryText = "Device audit reviewed ${record.apps.size} visible app(s): $findingsSummaryPhrase (${inspection.completeness.name})."
            if (inspection.completeness == InventoryCompleteness.PARTIAL) {
                operationRecorder.markOperationPartial(
                    handle = opHandle,
                    summaryCode = "DEVICE_AUDIT_PARTIAL_VISIBILITY",
                    summaryText = summaryText,
                    checksRunCount = checksRun,
                    checksSkippedCount = checksSkipped,
                    findingsCount = findings.size,
                    resultRefKind = "DEVICE_AUDIT",
                    resultRefId = auditId
                )
            } else {
                operationRecorder.completeOperation(
                    handle = opHandle,
                    summaryCode = "DEVICE_AUDIT_COMPLETE",
                    summaryText = summaryText,
                    checksRunCount = checksRun,
                    checksSkippedCount = checksSkipped,
                    findingsCount = findings.size,
                    resultRefKind = "DEVICE_AUDIT",
                    resultRefId = auditId
                )
            }

            Outcome.Success(record)
        } catch (ce: CancellationException) {
            operationRecorder.cancelOperation(
                handle = opHandle,
                summaryCode = "DEVICE_AUDIT_CANCELLED",
                summaryText = "Device security audit was cancelled."
            )
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.DEVICE_AUDIT_FAILED,
                summaryText = "Device security audit failed.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Device check failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}")
            )
        }
    }
}

class ObserveLatestDeviceAuditUseCase(
    private val repository: DeviceAuditRepository
) {
    operator fun invoke(): Flow<DeviceAuditRecord?> = repository.observeLatestAudit()
}

class ObserveDeviceAuditHistoryUseCase(
    private val repository: DeviceAuditRepository
) {
    operator fun invoke(limit: Int = 10): Flow<List<DeviceAuditSummary>> =
        repository.observeAuditHistory(limit)
}
