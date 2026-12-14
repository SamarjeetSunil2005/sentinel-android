package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.platform.IsolatedApkAnalysisOutcome
import com.example.sentinel.domain.platform.IsolatedApkAnalyzer
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.engine.assess.VerdictPolicy
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.file.ApkDeepAnalysisReport
import com.example.sentinel.engine.file.ApkDeepAnalysisStatus
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.SentinelEngineInfo
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext

/**
 * Runs deep APK structural, binary AXML manifest, DEX header, native ABI, and apksig
 * signature inspection strictly inside Sentinel's `android:isolatedProcess="true"` service.
 *
 * Security guarantee: If the isolated process is unavailable, times out, or crashes,
 * this use case NEVER falls back to running deep APK analysis in the main app process.
 */
class RunDeepApkAnalysisUseCase(
    private val isolatedApkAnalyzer: IsolatedApkAnalyzer,
    private val fileRepository: FileAnalysisRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    suspend operator fun invoke(
        record: FileAnalysisRecord,
        timeoutMs: Long = IsolatedApkAnalyzer.DEFAULT_TIMEOUT_MS
    ): Outcome<FileAnalysisRecord> = withContext(dispatchers.io) {
        val storedPath = record.sample.storedPath
        if (storedPath.isNullOrBlank()) {
            return@withContext Outcome.Failure(
                DomainError.NotFound("Temporary quarantined copy has been removed. Re-import the APK to run isolated deep inspection.")
            )
        }

        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.APK_DEEP_ANALYSIS,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "FILE_ANALYSIS",
            subjectId = record.id,
            summaryCode = "APK_DEEP_ANALYSIS_STARTED",
            summaryText = "Isolated APK deep inspection started."
        )

        val ipcStep = operationRecorder.startStep(
            handle = opHandle,
            stageCode = "ISOLATED_APK_EXECUTION",
            stageLabel = "Isolated APK service execution"
        )

        try {
            when (val outcome = isolatedApkAnalyzer.analyzeInIsolatedProcess(
                quarantineRelativePath = storedPath,
                declaredFileName = record.sample.firstOriginalName,
                timeoutMs = timeoutMs
            )) {
                is IsolatedApkAnalysisOutcome.Unavailable -> {
                    operationRecorder.failStep(
                        step = ipcStep,
                        errorCode = outcome.reasonCode,
                        details = mapOf("fallbackDisabled" to true)
                    )
                    operationRecorder.failOperation(
                        handle = opHandle,
                        errorCode = outcome.reasonCode,
                        summaryText = outcome.userMessage
                    )
                    Outcome.Failure(DomainError.Unexpected(outcome.userMessage))
                }

                is IsolatedApkAnalysisOutcome.TimedOut -> {
                    val err = DiagnosticErrorCatalog.FS_ISOLATED_PARSER_TIMEOUT
                    operationRecorder.failStep(
                        step = ipcStep,
                        errorCode = err,
                        details = mapOf("timeoutMs" to outcome.timeoutMs)
                    )
                    operationRecorder.failOperation(
                        handle = opHandle,
                        errorCode = err,
                        summaryText = DiagnosticErrorCatalog.lookupOrDefault(err).userMessage
                    )
                    Outcome.Failure(DomainError.Unexpected(DiagnosticErrorCatalog.lookupOrDefault(err).userMessage))
                }

                is IsolatedApkAnalysisOutcome.Crashed -> {
                    val err = DiagnosticErrorCatalog.FS_ISOLATED_PARSER_CRASHED
                    operationRecorder.failStep(
                        step = ipcStep,
                        errorCode = err,
                        details = mapOf("reason" to DiagnosticRedactor.sanitizeText(outcome.reason))
                    )
                    operationRecorder.failOperation(
                        handle = opHandle,
                        errorCode = err,
                        summaryText = DiagnosticErrorCatalog.lookupOrDefault(err).userMessage
                    )
                    Outcome.Failure(DomainError.Unexpected(DiagnosticErrorCatalog.lookupOrDefault(err).userMessage))
                }

                is IsolatedApkAnalysisOutcome.Completed -> {
                    val report = outcome.report
                    operationRecorder.completeStep(
                        step = ipcStep,
                        itemsEmitted = report.findings.size,
                        details = mapOf(
                            "status" to report.status.name,
                            "packageFormat" to report.layeredClassification.packageFormat.name,
                            "structureValidation" to report.layeredClassification.structureValidation.name,
                            "signatureStatus" to report.signatureSummary.status.name,
                            "dexCount" to report.dexFiles.size,
                            "nativeAbiCount" to report.nativeAbis.size
                        )
                    )

                    val now = clock.nowUtcMs()
                    val existingKeys = record.findings.map { it.code to it.title }.toSet()
                    val newFindings = report.findings
                        .filter { (it.code to it.title) !in existingKeys }
                        .map { draft ->
                            Finding(
                                id = Ulid.generate(now),
                                code = draft.code,
                                catalogVersion = SentinelEngineInfo.CATALOG_VERSION,
                                module = SourceModule.FILE,
                                subjectKind = "FILE_ANALYSIS",
                                subjectId = record.id,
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
                                createdAtUtcMs = now
                            )
                        }

                    val mergedFindings = record.findings + newFindings
                    val mergedStatus = when {
                        report.status == ApkDeepAnalysisStatus.PARTIAL || report.limitsHit.isNotEmpty() ->
                            AnalysisStatus.PARTIAL_LIMIT_HIT
                        record.status == AnalysisStatus.PARTIAL_LIMIT_HIT -> AnalysisStatus.PARTIAL_LIMIT_HIT
                        else -> AnalysisStatus.COMPLETE
                    }
                    val draftEquivalents = mergedFindings.map { f ->
                        com.example.sentinel.engine.model.FindingDraft(
                            code = f.code,
                            category = f.category,
                            evidenceClass = f.evidenceClass,
                            title = f.title,
                            explanation = f.explanation,
                            severity = f.severity,
                            confidence = f.confidence,
                            params = f.params,
                            evidence = f.evidence,
                            ruleId = f.ruleId
                        )
                    }
                    val updatedVerdict = VerdictPolicy.evaluate(draftEquivalents, mergedStatus)
                    val updatedChecksRun = (record.checksRun + buildDeepChecksRun(report)).distinct()
                    val updatedChecksNotRun = record.checksNotRun.filterNot {
                        it.startsWith("APK structural validation") ||
                            it.startsWith("APK cryptographic signature verification")
                    } + if (report.signatureSummary.status == SignatureStatus.NOT_CHECKED) {
                        listOf("APK cryptographic signature verification (not run for non-APK or failed structure)")
                    } else {
                        emptyList()
                    }

                    val updatedRecord = record.copy(
                        status = mergedStatus,
                        verdict = updatedVerdict,
                        isolationMode = IsolationMode.ISOLATED_SERVICE,
                        checksRun = updatedChecksRun,
                        checksNotRun = updatedChecksNotRun.distinct(),
                        limitsHit = (record.limitsHit + report.limitsHit).distinctBy { it.stage to it.kind },
                        findings = mergedFindings,
                        stageTimingsMs = record.stageTimingsMs + report.stageTimingsMs,
                        layeredClassification = report.layeredClassification,
                        apkDeepReport = report
                    )

                    val alertNeeded = updatedVerdict == Verdict.SUSPICIOUS ||
                        updatedVerdict == Verdict.LIKELY_MALICIOUS ||
                        updatedVerdict == Verdict.KNOWN_MALICIOUS
                    val securityEvent = if (alertNeeded) {
                        SecurityEvent(
                            id = Ulid.generate(now),
                            type = "APK_DEEP_FINDINGS",
                            sourceModule = SourceModule.FILE,
                            occurredAtUtcMs = now,
                            lastOccurredAtUtcMs = now,
                            recordedAtUtcMs = now,
                            occurrenceCount = 1,
                            severity = mergedFindings.maxByOrNull { it.severity.rank }?.severity ?: Severity.MEDIUM,
                            confidence = Confidence.HIGH,
                            summary = buildString {
                                append(record.sample.firstOriginalName ?: "APK sample")
                                report.manifest?.packageName?.let { append(" ($it)") }
                                append(" · ")
                                append(updatedVerdict.name)
                            },
                            entityKind = "FILE_ANALYSIS",
                            entityRef = record.id,
                            mode = EventMode.IMPORTED,
                            alertState = AlertState.OPEN,
                            dedupeKey = "apk_deep_${record.id}"
                        )
                    } else {
                        null
                    }

                    fileRepository.saveDeepApkAnalysisResult(
                        analysisId = record.id,
                        updatedRecord = updatedRecord,
                        newFindings = newFindings,
                        securityEvent = securityEvent
                    )

                    if (report.extractedIndicators.isNotEmpty() || report.manifest?.packageName != null) {
                        fileRepository.recordApkDeepIndicators(
                            analysisId = record.id,
                            packageName = report.manifest?.packageName,
                            signerSha256Digests = report.signatureSummary.signerSha256Digests,
                            extractedIocs = report.extractedIndicators,
                            observedAtUtcMs = now
                        )
                    }

                    val summaryText = buildString {
                        append("Isolated APK inspection completed (${report.layeredClassification.packageFormat.name}")
                        report.manifest?.packageName?.let { append(", $it") }
                        append(", signature: ${report.signatureSummary.status.name}, ${report.findings.size} finding(s)).")
                    }
                    if (report.status == ApkDeepAnalysisStatus.PARTIAL) {
                        operationRecorder.markOperationPartial(
                            handle = opHandle,
                            summaryCode = "APK_DEEP_ANALYSIS_PARTIAL",
                            summaryText = summaryText,
                            checksRunCount = updatedChecksRun.size,
                            checksSkippedCount = updatedChecksNotRun.size,
                            findingsCount = mergedFindings.size,
                            limitsHitCount = updatedRecord.limitsHit.size,
                            resultRefKind = "FILE_ANALYSIS",
                            resultRefId = record.id
                        )
                    } else {
                        operationRecorder.completeOperation(
                            handle = opHandle,
                            summaryCode = "APK_DEEP_ANALYSIS_COMPLETE",
                            summaryText = summaryText,
                            checksRunCount = updatedChecksRun.size,
                            checksSkippedCount = updatedChecksNotRun.size,
                            findingsCount = mergedFindings.size,
                            limitsHitCount = updatedRecord.limitsHit.size,
                            resultRefKind = "FILE_ANALYSIS",
                            resultRefId = record.id
                        )
                    }

                    Outcome.Success(updatedRecord)
                }
            }
        } catch (ce: CancellationException) {
            operationRecorder.cancelOperation(
                handle = opHandle,
                summaryCode = DiagnosticErrorCatalog.FS_OPERATION_CANCELLED,
                summaryText = "Isolated APK deep inspection was cancelled."
            )
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.FS_ANALYSIS_FAILED,
                summaryText = "Isolated APK deep inspection failed unexpectedly.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Isolated APK inspection failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}")
            )
        }
    }

    private fun buildDeepChecksRun(report: ApkDeepAnalysisReport): List<String> = buildList {
        add("Isolated APK ZIP central-directory & structural validation")
        if (report.manifest != null) {
            add("Isolated binary AndroidManifest.xml (AXML) inspection")
        }
        if (report.dexFiles.isNotEmpty() || report.layeredClassification.packageFormat == PackageFormat.APK_STRUCTURE_VERIFIED) {
            add("Bounded DEX header & native ABI inventory (no execution or loading)")
        }
        if (report.signatureSummary.status != SignatureStatus.NOT_CHECKED) {
            add("Cryptographic APK signature verification (apksig v1/v2/v3/v4)")
        }
    }
}
