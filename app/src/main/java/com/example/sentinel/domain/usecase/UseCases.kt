package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.ActionableAlertItem
import com.example.sentinel.domain.entity.ActionableAlertTargetKind
import com.example.sentinel.domain.entity.DashboardSummary
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileDeletionResult
import com.example.sentinel.domain.entity.FileDeletionScope
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.WipeReport
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.CaseRepository
import com.example.sentinel.domain.repository.DeviceAuditRepository
import com.example.sentinel.domain.repository.EventRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.MaintenanceRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.repository.UrlScanRepository
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticHealthStatus
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.LoggingCompleteness
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.file.GenericFileAnalyzer
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.SentinelEngineInfo
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext

class ImportAndAnalyzeFileUseCase(
    private val sampleStore: SampleQuarantineStore,
    private val fileRepository: FileAnalysisRepository,
    private val settingsRepository: SettingsRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    suspend operator fun invoke(
        uriString: String,
        onProgress: (ImportProgress) -> Unit = {}
    ): Outcome<FileAnalysisRecord> = withContext(dispatchers.io) {
        val startedAt = clock.nowUtcMs()
        val settings = settingsRepository.settings.first()
        val budget = ResourceBudget.forImportCapMiB(settings.importCapMiB)

        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.FILE_ANALYSIS,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "FILE_IMPORT",
            subjectId = null,
            summaryCode = "FILE_ANALYSIS_STARTED",
            summaryText = "File analysis started (cap ${settings.importCapMiB} MiB).",
            rulesetVersion = "none"
        )
        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "OPERATION_CREATED",
            stageLabel = "Operation created",
            durationMs = 0L,
            details = mapOf(
                "importCapMiB" to settings.importCapMiB,
                "isolationMode" to "RESTRICTED_GENERIC"
            )
        )

        val importWallStartNanos = clock.monotonicNanos()
        val importOutcome = try {
            sampleStore.importFromUri(
                uriString = uriString,
                budget = budget,
                onProgress = onProgress
            )
        } catch (ce: CancellationException) {
            operationRecorder.cancelOperation(
                handle = opHandle,
                summaryCode = DiagnosticErrorCatalog.FS_OPERATION_CANCELLED,
                summaryText = "File check was cancelled during import."
            )
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.FS_SOURCE_UNAVAILABLE,
                summaryText = "File import failed unexpectedly.",
                throwable = t
            )
            return@withContext Outcome.Failure(
                DomainError.Unexpected("File import failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}")
            )
        }
        val importWallDurationMs = ((clock.monotonicNanos() - importWallStartNanos).coerceAtLeast(0L)) / 1_000_000L

        val imported = when (importOutcome) {
            is Outcome.Failure -> {
                val (failedStageCode, failedStageLabel, errorCode, limitCode) = when (val err = importOutcome.error) {
                    is DomainError.ImportSizeExceeded -> Quad(
                        "IMPORT_LIMIT_CHECK",
                        "Import size limit check",
                        DiagnosticErrorCatalog.FS_IMPORT_LIMIT_EXCEEDED,
                        err.limitHit.kind.name
                    )
                    is DomainError.StorageUnavailable -> Quad(
                        "QUARANTINE_COPY",
                        "Quarantine copy",
                        DiagnosticErrorCatalog.FS_QUARANTINE_WRITE_FAILED,
                        null
                    )
                    is DomainError.UnreadableSource -> Quad(
                        "SOURCE_OPEN",
                        "Source stream open",
                        if (err.isPermissionDenied) {
                            DiagnosticErrorCatalog.FS_SOURCE_PERMISSION_DENIED
                        } else {
                            DiagnosticErrorCatalog.FS_SOURCE_UNAVAILABLE
                        },
                        null
                    )
                    else -> Quad(
                        "SOURCE_OPEN",
                        "Source stream open",
                        DiagnosticErrorCatalog.FS_ANALYSIS_FAILED,
                        null
                    )
                }
                val failedStep = operationRecorder.startStep(
                    handle = opHandle,
                    stageCode = failedStageCode,
                    stageLabel = failedStageLabel
                )
                operationRecorder.failStep(
                    step = failedStep,
                    errorCode = errorCode,
                    errorType = importOutcome.error::class.simpleName,
                    limitCode = limitCode,
                    details = mapOf("importWallMs" to importWallDurationMs)
                )
                operationRecorder.failOperation(
                    handle = opHandle,
                    errorCode = errorCode,
                    summaryText = DiagnosticErrorCatalog.lookupOrDefault(errorCode).userMessage,
                    checksRunCount = 1,
                    limitsHitCount = if (importOutcome.error is DomainError.ImportSizeExceeded) 1 else 0
                )
                return@withContext importOutcome
            }
            is Outcome.Success -> importOutcome.value
        }

        val telemetry = imported.importTelemetry
        val sourceOpenMs = telemetry?.sourceOpenDurationMs ?: 0L
        val metadataReadMs = telemetry?.metadataReadDurationMs ?: 0L
        val limitCheckMs = telemetry?.importLimitCheckDurationMs ?: 0L
        val quarantineCopyMs = telemetry?.quarantineCopyDurationMs ?: importWallDurationMs
        val sha256Ms = telemetry?.sha256DurationMs ?: 0L
        val sha1Ms = telemetry?.sha1DurationMs ?: 0L
        val md5Ms = telemetry?.md5DurationMs ?: 0L

        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "SOURCE_OPEN",
            stageLabel = "Source stream opened",
            durationMs = sourceOpenMs,
            bytesInput = imported.sizeBytes
        )
        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "SOURCE_METADATA_READ",
            stageLabel = "Source metadata read",
            durationMs = metadataReadMs,
            bytesInput = imported.sizeBytes,
            details = mapOf(
                "declaredMime" to (imported.declaredMime ?: "none"),
                "hasDisplayName" to !imported.originalFileName.isNullOrBlank()
            )
        )
        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "IMPORT_LIMIT_CHECK",
            stageLabel = "Import size limit check",
            durationMs = limitCheckMs,
            bytesInput = imported.sizeBytes,
            details = mapOf("maxImportBytes" to budget.maxImportBytes)
        )
        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "QUARANTINE_COPY",
            stageLabel = "Bounded quarantine copy",
            durationMs = quarantineCopyMs,
            bytesInput = imported.sizeBytes,
            bytesOutput = imported.sizeBytes
        )
        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "HASH_SHA256",
            stageLabel = "SHA-256 digest",
            durationMs = sha256Ms,
            bytesInput = imported.sizeBytes,
            details = mapOf("sha256Prefix" to imported.sha256.take(12))
        )
        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "HASH_SHA1",
            stageLabel = "SHA-1 digest",
            durationMs = sha1Ms,
            bytesInput = imported.sizeBytes
        )
        operationRecorder.recordInstantStep(
            handle = opHandle,
            stageCode = "HASH_MD5",
            stageLabel = "MD5 digest",
            durationMs = md5Ms,
            bytesInput = imported.sizeBytes
        )

        try {
            onProgress(
                ImportProgress(
                    stageLabel = "Finishing analysis…",
                    bytesProcessed = imported.sizeBytes,
                    totalBytesKnown = imported.sizeBytes
                )
            )

            val analysisResult = withContext(dispatchers.default) {
                GenericFileAnalyzer.analyze(
                    originalFileName = imported.originalFileName,
                    declaredMime = imported.declaredMime,
                    sizeBytes = imported.sizeBytes,
                    headerBytes = imported.headerBytes
                )
            }

            val magicMs = analysisResult.stageTimingsMs["MAGIC_BYTE_IDENTIFICATION"] ?: 0L
            val compareMs = analysisResult.stageTimingsMs["DECLARED_TYPE_COMPARISON"] ?: 0L
            val evalMs = analysisResult.stageTimingsMs["FINDING_EVALUATION"] ?: 0L
            val verdictMs = analysisResult.stageTimingsMs["VERDICT_CALCULATION"] ?: 0L

            operationRecorder.recordInstantStep(
                handle = opHandle,
                stageCode = "MAGIC_BYTE_IDENTIFICATION",
                stageLabel = "Magic-byte identification",
                durationMs = magicMs,
                bytesInput = imported.headerBytes.size.toLong(),
                details = mapOf(
                    "detectedType" to analysisResult.detection.detectedType.name,
                    "containerFormat" to analysisResult.layeredClassification.containerFormat.name,
                    "packageFormat" to analysisResult.layeredClassification.packageFormat.name,
                    "structureValidation" to analysisResult.layeredClassification.structureValidation.name,
                    "signatureStatus" to analysisResult.layeredClassification.signatureStatus.name,
                    "confidence" to analysisResult.detection.confidence.name
                )
            )
            operationRecorder.recordInstantStep(
                handle = opHandle,
                stageCode = "DECLARED_TYPE_COMPARISON",
                stageLabel = "Declared type comparison",
                durationMs = compareMs,
                details = mapOf("declaredMime" to (imported.declaredMime ?: "none"))
            )
            operationRecorder.recordInstantStep(
                handle = opHandle,
                stageCode = "FINDING_EVALUATION",
                stageLabel = "Finding evaluation",
                durationMs = evalMs,
                itemsEmitted = analysisResult.findings.size
            )
            operationRecorder.recordInstantStep(
                handle = opHandle,
                stageCode = "VERDICT_CALCULATION",
                stageLabel = "Verdict calculation",
                durationMs = verdictMs,
                details = mapOf(
                    "verdict" to analysisResult.verdict.name,
                    "status" to analysisResult.status.name
                )
            )
            operationRecorder.skipStep(
                handle = opHandle,
                stageCode = "DEEP_FORMAT_PARSING",
                stageLabel = "Deep structural format parsing",
                reasonCode = "NOT_IMPLEMENTED_REQUIRES_ISOLATED_POC_0_2",
                details = mapOf("isolationMode" to analysisResult.isolationMode.name)
            )

            val completedAt = clock.nowUtcMs()
            val sampleId = Ulid.generate(startedAt)
            val analysisId = Ulid.generate(completedAt)
            val retentionMs = settings.quarantineRetentionDays.toLong() * 86_400_000L

            val sample = FileSample(
                id = sampleId,
                sha256 = imported.sha256,
                sha1 = imported.sha1,
                md5 = imported.md5,
                sizeBytes = imported.sizeBytes,
                detectedType = analysisResult.detection.detectedType,
                signatureLabel = analysisResult.detection.signatureLabel,
                magicHexPreview = analysisResult.detection.magicHexPreview,
                detectionConfidence = analysisResult.detection.confidence,
                declaredMime = imported.declaredMime,
                firstOriginalName = imported.originalFileName,
                origin = "SAF_PICKER",
                importedAtUtcMs = startedAt,
                storedPath = imported.quarantineRelativePath,
                storedUntilUtcMs = completedAt + retentionMs,
                pinned = false
            )

            val findings = analysisResult.findings.map { draft ->
                Finding(
                    id = Ulid.generate(completedAt),
                    code = draft.code,
                    catalogVersion = SentinelEngineInfo.CATALOG_VERSION,
                    module = SourceModule.FILE,
                    subjectKind = "FILE_ANALYSIS",
                    subjectId = analysisId,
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

            val stageTimingsMs = linkedMapOf(
                "SOURCE_OPEN" to sourceOpenMs,
                "SOURCE_METADATA_READ" to metadataReadMs,
                "IMPORT_LIMIT_CHECK" to limitCheckMs,
                "QUARANTINE_COPY" to quarantineCopyMs,
                "HASH_SHA256" to sha256Ms,
                "HASH_SHA1" to sha1Ms,
                "HASH_MD5" to md5Ms,
                "MAGIC_BYTE_IDENTIFICATION" to magicMs,
                "DECLARED_TYPE_COMPARISON" to compareMs,
                "FINDING_EVALUATION" to evalMs,
                "VERDICT_CALCULATION" to verdictMs
            )

            val persistStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "ROOM_PERSISTENCE",
                stageLabel = "Save analysis to Room"
            )
            val persistStartNanos = clock.monotonicNanos()

            val record = FileAnalysisRecord(
                id = analysisId,
                sample = sample,
                startedAtUtcMs = startedAt,
                completedAtUtcMs = completedAt,
                status = analysisResult.status,
                verdict = analysisResult.verdict,
                isolationMode = analysisResult.isolationMode,
                engineVersion = SentinelEngineInfo.ENGINE_VERSION,
                rulesetVersion = "none",
                checksRun = analysisResult.checksRun,
                checksNotRun = analysisResult.checksNotRun,
                limitsHit = analysisResult.limitsHit,
                findings = findings,
                stageTimingsMs = stageTimingsMs,
                layeredClassification = analysisResult.layeredClassification
            )

            val eventSeverity = when (analysisResult.verdict) {
                Verdict.KNOWN_MALICIOUS -> Severity.CRITICAL
                Verdict.LIKELY_MALICIOUS -> Severity.HIGH
                Verdict.SUSPICIOUS -> Severity.MEDIUM
                Verdict.UNDETERMINED -> Severity.LOW
                Verdict.NOT_FLAGGED -> Severity.INFO
            }
            val event = SecurityEvent(
                id = Ulid.generate(completedAt),
                type = if (analysisResult.verdict == Verdict.SUSPICIOUS) {
                    "FILE_SUSPICIOUS_STRUCTURE"
                } else {
                    "FILE_ANALYZED"
                },
                sourceModule = SourceModule.FILE,
                occurredAtUtcMs = completedAt,
                lastOccurredAtUtcMs = completedAt,
                recordedAtUtcMs = completedAt,
                occurrenceCount = 1,
                severity = eventSeverity,
                confidence = analysisResult.detection.confidence,
                summary = buildString {
                    append(imported.originalFileName ?: "Unnamed sample")
                    append(" · ")
                    append(analysisResult.detection.detectedType.displayName)
                    append(" · ")
                    append(analysisResult.verdict.name)
                },
                entityKind = "FILE_SHA256",
                entityRef = imported.sha256,
                mode = EventMode.IMPORTED,
                alertState = if (analysisResult.verdict == Verdict.SUSPICIOUS ||
                    analysisResult.verdict == Verdict.LIKELY_MALICIOUS ||
                    analysisResult.verdict == Verdict.KNOWN_MALICIOUS
                ) {
                    AlertState.OPEN
                } else {
                    AlertState.NONE
                },
                dedupeKey = null
            )

            try {
                fileRepository.saveAnalysisBundle(record = record, securityEvent = event)
            } catch (ce: CancellationException) {
                operationRecorder.cancelStep(persistStep)
                throw ce
            } catch (t: Throwable) {
                if (DiagnosticRedactor.isFatalError(t)) throw t
                operationRecorder.failStep(
                    step = persistStep,
                    errorCode = DiagnosticErrorCatalog.FS_RESULT_PERSISTENCE_FAILED,
                    errorType = t::class.simpleName
                )
                operationRecorder.failOperation(
                    handle = opHandle,
                    errorCode = DiagnosticErrorCatalog.FS_RESULT_PERSISTENCE_FAILED,
                    summaryText = "File analysis finished but Room persistence failed.",
                    checksRunCount = analysisResult.checksRun.size,
                    checksSkippedCount = analysisResult.checksNotRun.size,
                    limitsHitCount = analysisResult.limitsHit.size,
                    throwable = t
                )
                sampleStore.deleteQuarantineFile(imported.quarantineRelativePath)
                return@withContext Outcome.Failure(
                    DomainError.Unexpected("Analysis persistence failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}")
                )
            }

            val persistDurationMs = ((clock.monotonicNanos() - persistStartNanos).coerceAtLeast(0L)) / 1_000_000L
            stageTimingsMs["ROOM_PERSISTENCE"] = persistDurationMs
            operationRecorder.completeStep(
                step = persistStep,
                itemsEmitted = 1 + findings.size,
                details = mapOf("analysisId" to analysisId),
                overrideDurationMs = persistDurationMs
            )

            operationRecorder.recordInstantStep(
                handle = opHandle,
                stageCode = "OPERATION_COMPLETE",
                stageLabel = "Operation completed",
                durationMs = 0L,
                details = mapOf("verdict" to analysisResult.verdict.name)
            )

            val completeness = if (operationRecorder.currentHealthStatus() == DiagnosticHealthStatus.DEGRADED) {
                LoggingCompleteness.DEGRADED
            } else {
                LoggingCompleteness.COMPLETE
            }
            val summaryText = "File analyzed (${analysisResult.detection.detectedType.displayName}, ${analysisResult.verdict.name}, ${findings.size} finding(s))."
            if (analysisResult.status == AnalysisStatus.PARTIAL_LIMIT_HIT) {
                operationRecorder.markOperationPartial(
                    handle = opHandle,
                    summaryCode = "FILE_ANALYSIS_PARTIAL",
                    summaryText = summaryText,
                    checksRunCount = analysisResult.checksRun.size,
                    checksSkippedCount = analysisResult.checksNotRun.size,
                    findingsCount = findings.size,
                    limitsHitCount = analysisResult.limitsHit.size,
                    resultRefKind = "FILE_ANALYSIS",
                    resultRefId = analysisId,
                    loggingCompleteness = completeness
                )
            } else {
                operationRecorder.completeOperation(
                    handle = opHandle,
                    summaryCode = "FILE_ANALYSIS_COMPLETE",
                    summaryText = summaryText,
                    checksRunCount = analysisResult.checksRun.size,
                    checksSkippedCount = analysisResult.checksNotRun.size,
                    findingsCount = findings.size,
                    limitsHitCount = analysisResult.limitsHit.size,
                    resultRefKind = "FILE_ANALYSIS",
                    resultRefId = analysisId,
                    loggingCompleteness = completeness
                )
            }

            Outcome.Success(record.copy(stageTimingsMs = stageTimingsMs.toMap()))
        } catch (ce: CancellationException) {
            sampleStore.deleteQuarantineFile(imported.quarantineRelativePath)
            operationRecorder.cancelOperation(
                handle = opHandle,
                summaryCode = DiagnosticErrorCatalog.FS_OPERATION_CANCELLED,
                summaryText = "File analysis cancelled; temporary quarantine copy removed."
            )
            throw ce
        } catch (t: Throwable) {
            sampleStore.deleteQuarantineFile(imported.quarantineRelativePath)
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.FS_ANALYSIS_FAILED,
                summaryText = "File analysis failed unexpectedly.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Analysis persistence failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}")
            )
        }
    }

    private data class Quad(
        val stageCode: String,
        val stageLabel: String,
        val errorCode: String,
        val limitCode: String?
    )
}

class DeleteFileSampleUseCase(
    private val sampleStore: SampleQuarantineStore,
    private val fileRepository: FileAnalysisRepository,
    private val dispatchers: DispatcherProvider,
    private val auditLogRepository: AuditLogRepository? = null,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    /**
     * Backward-compatible entry point deleting both temporary file and analysis history.
     */
    suspend operator fun invoke(sampleId: String): Outcome<Unit> {
        return when (val result = delete(sampleId, FileDeletionScope.FILE_AND_HISTORY)) {
            is Outcome.Success -> Outcome.Success(Unit)
            is Outcome.Failure -> result
        }
    }

    /**
     * Performs an explicit deletion scope and returns an accurate user-facing outcome message:
     * - TEMPORARY_FILE_ONLY -> "Temporary file deleted. Analysis history retained."
     * - ANALYSIS_HISTORY_ONLY -> "Analysis history deleted."
     * - FILE_AND_HISTORY -> "File and analysis history deleted." (or "Analysis history deleted." if no temporary file existed)
     */
    suspend fun delete(
        sampleId: String,
        scope: FileDeletionScope
    ): Outcome<FileDeletionResult> = withContext(dispatchers.io) {
        try {
            val storedPath = fileRepository.getSampleStoredPath(sampleId)
            val hadTemporaryFile = !storedPath.isNullOrBlank()
            suspend fun removeQuarantineFileOrFail(path: String): Outcome.Failure? {
                val deleted = sampleStore.deleteQuarantineFile(path)
                if (!deleted && sampleStore.quarantineFileExists(path)) {
                    return Outcome.Failure(
                        DomainError.StorageUnavailable(
                            "Could not remove the temporary quarantined file from internal storage."
                        )
                    )
                }
                return null
            }

            val result = when (scope) {
                FileDeletionScope.TEMPORARY_FILE_ONLY -> {
                    if (hadTemporaryFile) {
                        removeQuarantineFileOrFail(storedPath)?.let { return@withContext it }
                        fileRepository.clearQuarantineCopy(sampleId)
                    }
                    FileDeletionResult(
                        scope = scope,
                        temporaryFileRemoved = hadTemporaryFile,
                        analysisHistoryRemoved = false,
                        userMessage = if (hadTemporaryFile) {
                            "Temporary file deleted. Analysis history retained."
                        } else {
                            "Temporary file was already removed. Analysis history retained."
                        }
                    )
                }

                FileDeletionScope.ANALYSIS_HISTORY_ONLY -> {
                    // Never leave an orphaned temporary copy behind on disk if history is removed
                    if (hadTemporaryFile) {
                        removeQuarantineFileOrFail(storedPath)?.let { return@withContext it }
                    }
                    fileRepository.deleteSampleAndAnalyses(sampleId)
                    FileDeletionResult(
                        scope = if (hadTemporaryFile) FileDeletionScope.FILE_AND_HISTORY else scope,
                        temporaryFileRemoved = hadTemporaryFile,
                        analysisHistoryRemoved = true,
                        userMessage = if (hadTemporaryFile) {
                            "File and analysis history deleted."
                        } else {
                            "Analysis history deleted."
                        }
                    )
                }

                FileDeletionScope.FILE_AND_HISTORY -> {
                    if (hadTemporaryFile) {
                        removeQuarantineFileOrFail(storedPath)?.let { return@withContext it }
                    }
                    fileRepository.deleteSampleAndAnalyses(sampleId)
                    FileDeletionResult(
                        scope = if (hadTemporaryFile) scope else FileDeletionScope.ANALYSIS_HISTORY_ONLY,
                        temporaryFileRemoved = hadTemporaryFile,
                        analysisHistoryRemoved = true,
                        userMessage = if (hadTemporaryFile) {
                            "File and analysis history deleted."
                        } else {
                            "Analysis history deleted."
                        }
                    )
                }
            }

            runCatching {
                auditLogRepository?.append(
                    actor = "USER",
                    action = "FILE_SAMPLE_DELETED",
                    targetKind = "FILE_SAMPLE",
                    targetId = sampleId,
                    details = mapOf(
                        "requestedScope" to scope.name,
                        "effectiveScope" to result.scope.name,
                        "temporaryFileRemoved" to result.temporaryFileRemoved,
                        "analysisHistoryRemoved" to result.analysisHistoryRemoved
                    )
                )
            }
            operationRecorder.log(
                level = DiagnosticLogLevel.INFO,
                component = "filesleuth.delete",
                code = "FILE_SAMPLE_DELETED",
                message = "Sample deletion completed (${result.scope.name}).",
                details = mapOf(
                    "sampleId" to sampleId,
                    "temporaryFileRemoved" to result.temporaryFileRemoved,
                    "analysisHistoryRemoved" to result.analysisHistoryRemoved
                )
            )
            Outcome.Success(result)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            Outcome.Failure(
                DomainError.Unexpected("Failed to delete sample: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}")
            )
        }
    }
}

class ObserveDashboardSummaryUseCase(
    private val fileRepository: FileAnalysisRepository,
    private val eventRepository: EventRepository,
    private val caseRepository: CaseRepository,
    private val capabilityInspector: CapabilityInspector,
    private val deviceAuditRepository: DeviceAuditRepository? = null,
    private val urlScanRepository: UrlScanRepository? = null
) {
    operator fun invoke(): Flow<DashboardSummary> {
        val coreFlow = combine(
            fileRepository.observeSampleCount(),
            eventRepository.observeOpenAlerts(),
            caseRepository.observeOpenCaseCount(),
            eventRepository.observeRecentEvents(limit = 20),
            fileRepository.observeRecentAnalyses(limit = 50)
        ) { sampleCount, openAlerts, openCases, recentEvents, allAnalyses ->
            CoreDashboardInputs(
                sampleCount = sampleCount,
                openAlerts = openAlerts,
                openCases = openCases,
                recentEvents = recentEvents,
                allAnalyses = allAnalyses
            )
        }

        val auditSummaryFlow = deviceAuditRepository
            ?.observeLatestAudit()
            ?.map { it?.toSummary() }
            ?: flowOf(null)
        val auditCountFlow = deviceAuditRepository?.observeAuditCount() ?: flowOf(0)
        val urlScanCountFlow = urlScanRepository?.observeScanCount() ?: flowOf(0)

        return combine(
            coreFlow,
            auditSummaryFlow,
            auditCountFlow,
            urlScanCountFlow
        ) { core, latestAudit, auditCount, urlScanCount ->
            // Build unresolved file findings directly from existing file analyses so every alert
            // maps to an exact file record and deleted files can never produce phantom warnings.
            val unresolvedFileFindings = core.allAnalyses
                .filter { record ->
                    record.verdict == Verdict.SUSPICIOUS ||
                        record.verdict == Verdict.LIKELY_MALICIOUS ||
                        record.verdict == Verdict.KNOWN_MALICIOUS
                }
                .map { record ->
                    val fileName = record.sample.firstOriginalName ?: "Unnamed file"
                    val primaryFinding = record.findings.maxByOrNull { it.severity.rank }
                    val severity = primaryFinding?.severity ?: when (record.verdict) {
                        Verdict.KNOWN_MALICIOUS -> Severity.CRITICAL
                        Verdict.LIKELY_MALICIOUS -> Severity.HIGH
                        else -> Severity.MEDIUM
                    }
                    ActionableAlertItem(
                        id = "file_${record.id}",
                        module = SourceModule.FILE,
                        title = fileName,
                        detail = primaryFinding?.title ?: "File check flagged for review",
                        severity = severity,
                        occurredAtUtcMs = record.completedAtUtcMs ?: record.startedAtUtcMs,
                        targetKind = ActionableAlertTargetKind.FILE_ANALYSIS,
                        targetId = record.id
                    )
                }

            val unresolvedDeviceFindings = core.openAlerts
                .filter { it.sourceModule == SourceModule.DEVICE }
                .take(1) // Only surface the active device audit alert; prior audits are superseded
                .map { event ->
                    val attentionCount = latestAudit?.attentionFindingCount ?: 1
                    val title = if (attentionCount == 1) {
                        "Device security · 1 item to review"
                    } else {
                        "Device security · $attentionCount items to review"
                    }
                    ActionableAlertItem(
                        id = "device_${event.id}",
                        module = SourceModule.DEVICE,
                        title = title,
                        detail = event.summary,
                        severity = event.severity,
                        occurredAtUtcMs = event.occurredAtUtcMs,
                        targetKind = ActionableAlertTargetKind.DEVICE_AUDIT,
                        targetId = event.entityRef
                    )
                }

            val unresolvedLinkFindings = core.openAlerts
                .filter { it.sourceModule == SourceModule.URL }
                .map { event ->
                    ActionableAlertItem(
                        id = "link_${event.id}",
                        module = SourceModule.URL,
                        title = event.summary.removePrefix("Checked link ").substringBefore(" · ").ifBlank { "Flagged link" },
                        detail = event.summary,
                        severity = event.severity,
                        occurredAtUtcMs = event.occurredAtUtcMs,
                        targetKind = ActionableAlertTargetKind.URL_SCAN,
                        targetId = event.entityRef
                    )
                }

            val totalUnresolved = unresolvedFileFindings.size +
                unresolvedDeviceFindings.size +
                unresolvedLinkFindings.size

            DashboardSummary(
                analyzedFileCount = core.sampleCount,
                openAlertCount = totalUnresolved,
                openCaseCount = core.openCases,
                recentEvents = core.recentEvents,
                latestFileAnalysis = core.allAnalyses.firstOrNull(),
                capabilities = capabilityInspector.inspectCurrentCapabilities(),
                recentFileAnalyses = core.allAnalyses.take(3),
                latestDeviceAudit = latestAudit,
                deviceAuditCount = auditCount,
                urlScanCount = urlScanCount,
                unresolvedFileFindings = unresolvedFileFindings,
                unresolvedDeviceFindings = unresolvedDeviceFindings,
                unresolvedLinkFindings = unresolvedLinkFindings
            )
        }
    }

    private data class CoreDashboardInputs(
        val sampleCount: Int,
        val openAlerts: List<SecurityEvent>,
        val openCases: Int,
        val recentEvents: List<SecurityEvent>,
        val allAnalyses: List<FileAnalysisRecord>
    )
}

class WipeAllDataUseCase(
    private val maintenanceRepository: MaintenanceRepository,
    private val dispatchers: DispatcherProvider
) {
    suspend operator fun invoke(): Outcome<WipeReport> = withContext(dispatchers.io) {
        try {
            Outcome.Success(maintenanceRepository.wipeAllLocalData())
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            Outcome.Failure(
                DomainError.Unexpected("Complete wipe failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}")
            )
        }
    }
}
