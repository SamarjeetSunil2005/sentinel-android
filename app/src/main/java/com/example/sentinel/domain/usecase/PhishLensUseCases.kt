package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.LinkSafeFetcher
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.domain.repository.ReputationProvider
import com.example.sentinel.domain.repository.UrlScanRepository
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.url.ReputationHit
import com.example.sentinel.engine.url.UrlAnalyzer
import com.example.sentinel.engine.url.UrlScanRecord
import com.example.sentinel.engine.url.UrlScanSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.withContext

class AnalyzeUrlUseCase(
    private val urlScanRepository: UrlScanRepository,
    private val reputationProviders: List<ReputationProvider>,
    private val safeFetcher: LinkSafeFetcher,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder,
    private val auditLogRepository: AuditLogRepository? = null
) {
    /**
     * Analyzes a URL offline by default. Live destination inspection via [safeFetcher] is
     * executed ONLY when [allowSafeFetch] is explicitly true (confirmed per-check by the user).
     */
    suspend operator fun invoke(
        rawUrl: String,
        source: UrlScanSource,
        allowSafeFetch: Boolean = false
    ): Outcome<UrlScanRecord> = withContext(dispatchers.io) {
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.URL_ANALYSIS,
            sourceModule = SourceModule.URL,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "URL_SCAN",
            summaryCode = "URL_ANALYSIS_STARTED",
            summaryText = "Link check started (offline default; safeFetch=$allowSafeFetch)."
        )

        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) {
            val parseStep = operationRecorder.startStep(opHandle, "URL_NORMALIZATION", "Normalize URL")
            operationRecorder.failStep(parseStep, DiagnosticErrorCatalog.URL_INVALID_INPUT)
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.URL_INVALID_INPUT,
                summaryText = "Link input was empty."
            )
            return@withContext Outcome.Failure(DomainError.UnreadableSource("Enter or paste a link to check."))
        }

        try {
            val now = clock.nowUtcMs()
            val parseStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "URL_NORMALIZATION",
                stageLabel = "Offline URL parse & structural check"
            )
            // Step 1: initial offline parse to get normalized host/IP for local reputation lookup
            val preDraft = UrlAnalyzer.analyzeOffline(trimmed)
            operationRecorder.completeStep(
                step = parseStep,
                details = mapOf(
                    "scheme" to preDraft.scheme,
                    "isIdn" to preDraft.isIdn,
                    "isShortener" to preDraft.isShortener,
                    "isIpLiteral" to preDraft.isIpLiteral,
                    "source" to source.name
                )
            )

            val repStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "LOCAL_REPUTATION_LOOKUP",
                stageLabel = "Local indicator & blocklist lookup"
            )
            val repHits = mutableListOf<ReputationHit>()
            if (preDraft.asciiHost.isNotBlank()) {
                for (provider in reputationProviders) {
                    repHits.addAll(
                        provider.lookup(
                            normalizedUrl = preDraft.normalizedUrl,
                            asciiHost = preDraft.asciiHost,
                            extractedIp = preDraft.extractedIp
                        )
                    )
                }
            }
            operationRecorder.completeStep(
                step = repStep,
                itemsProcessed = reputationProviders.size,
                itemsEmitted = repHits.size
            )

            // Step 2: optional live SafeFetcher inspection ONLY when explicitly consented by user
            val safeFetchSummary = if (allowSafeFetch && preDraft.scheme in setOf("http", "https") && preDraft.asciiHost.isNotBlank()) {
                runCatching {
                    auditLogRepository?.append(
                        actor = "USER",
                        action = "SAFE_FETCH_CONSENT_USED",
                        targetKind = "URL_HOST",
                        targetId = preDraft.asciiHost,
                        details = mapOf("scheme" to preDraft.scheme)
                    )
                }
                val fetchStep = operationRecorder.startStep(
                    handle = opHandle,
                    stageCode = "SAFE_FETCH",
                    stageLabel = "Opt-in SafeFetcher destination check"
                )
                val summary = safeFetcher.inspectDestination(preDraft.normalizedUrl)
                val hopCount = summary.redirectChain.size
                if (summary.blockedByPolicy) {
                    operationRecorder.failStep(
                        step = fetchStep,
                        errorCode = DiagnosticErrorCatalog.URL_FETCH_BLOCKED_BY_POLICY,
                        details = mapOf("hops" to hopCount)
                    )
                } else {
                    operationRecorder.completeStep(
                        step = fetchStep,
                        itemsProcessed = hopCount,
                        details = mapOf(
                            "attempted" to summary.attempted,
                            "hopCount" to hopCount,
                            "finalStatusCode" to (summary.httpStatusCode ?: 0)
                        )
                    )
                }
                summary
            } else {
                operationRecorder.skipStep(
                    handle = opHandle,
                    stageCode = "SAFE_FETCH",
                    stageLabel = "Opt-in SafeFetcher destination check",
                    reasonCode = if (!allowSafeFetch) "OPT_IN_NOT_REQUESTED" else "UNSUPPORTED_SCHEME"
                )
                null
            }

            // Step 3: final deterministic evaluation combining offline + local reputation + opt-in fetch
            val evalStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "VERDICT_CALCULATION",
                stageLabel = "Calculate link findings and verdict"
            )
            val draft = UrlAnalyzer.analyzeOffline(
                rawInput = trimmed,
                reputationHits = repHits,
                safeFetchSummary = safeFetchSummary
            )
            operationRecorder.completeStep(
                step = evalStep,
                itemsEmitted = draft.findings.size,
                details = mapOf("verdict" to draft.verdict.name)
            )

            val scanId = Ulid.generate(now)
            val findings = draft.findings.mapIndexed { idx, f ->
                Finding(
                    id = "${scanId}_f$idx",
                    code = f.code,
                    catalogVersion = 1,
                    module = SourceModule.URL,
                    subjectKind = "URL_SCAN",
                    subjectId = scanId,
                    category = f.category,
                    evidenceClass = f.evidenceClass,
                    title = f.title,
                    explanation = f.explanation,
                    severity = f.severity,
                    confidence = f.confidence,
                    params = f.params,
                    evidence = f.evidence,
                    ruleId = f.ruleId,
                    engineVersion = UrlAnalyzer.ENGINE_VERSION,
                    createdAtUtcMs = now
                )
            }

            val record = UrlScanRecord(
                id = scanId,
                scannedAtUtcMs = now,
                source = source,
                rawUrlRedacted = draft.redactedUrl,
                normalizedUrl = draft.redactedUrl,
                scheme = draft.scheme,
                host = draft.host,
                asciiHost = draft.asciiHost,
                displayHost = draft.displayHost,
                verdict = draft.verdict,
                findings = findings,
                checksRun = draft.checksRun,
                checksNotRun = draft.checksNotRun,
                safeFetchSummary = safeFetchSummary,
                isIdn = draft.isIdn,
                isShortener = draft.isShortener,
                isIpLiteral = draft.isIpLiteral
            )

            val eventSeverity = when (draft.verdict) {
                Verdict.KNOWN_MALICIOUS -> Severity.CRITICAL
                Verdict.LIKELY_MALICIOUS -> Severity.HIGH
                Verdict.SUSPICIOUS -> Severity.MEDIUM
                Verdict.NOT_FLAGGED, Verdict.UNDETERMINED -> Severity.INFO
            }
            val event = SecurityEvent(
                id = Ulid.generate(now + 1),
                type = "URL_SCANNED",
                sourceModule = SourceModule.URL,
                occurredAtUtcMs = now,
                lastOccurredAtUtcMs = now,
                recordedAtUtcMs = now,
                occurrenceCount = 1,
                severity = eventSeverity,
                confidence = Confidence.HIGH,
                summary = "Checked link ${draft.displayHost.ifBlank { draft.redactedUrl.take(40) }} · ${draft.verdict.name}",
                entityKind = "URL_SCAN",
                entityRef = scanId,
                mode = EventMode.MANUAL,
                alertState = if (eventSeverity == Severity.INFO) AlertState.NONE else AlertState.OPEN,
                dedupeKey = null
            )

            val persistStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "ROOM_PERSISTENCE",
                stageLabel = "Save link check to Room"
            )
            try {
                urlScanRepository.saveScanBundle(
                    record = record,
                    extractedDomain = draft.extractedDomain,
                    extractedIp = draft.extractedIp,
                    securityEvent = event
                )
                operationRecorder.completeStep(persistStep, itemsEmitted = 1 + findings.size)
            } catch (t: Throwable) {
                if (DiagnosticRedactor.isFatalError(t)) throw t
                operationRecorder.failStep(persistStep, DiagnosticErrorCatalog.DB_WRITE_FAILED, t::class.simpleName)
                operationRecorder.failOperation(
                    handle = opHandle,
                    errorCode = DiagnosticErrorCatalog.DB_WRITE_FAILED,
                    summaryText = "Could not persist link check to Room.",
                    checksRunCount = draft.checksRun.size,
                    checksSkippedCount = draft.checksNotRun.size,
                    throwable = t
                )
                return@withContext Outcome.Failure(
                    DomainError.Unexpected("Unable to save link check: ${DiagnosticRedactor.sanitizeText(t.message ?: t::class.simpleName ?: "error")}")
                )
            }

            operationRecorder.completeOperation(
                handle = opHandle,
                summaryCode = "URL_ANALYSIS_COMPLETE",
                summaryText = "Link analyzed (${draft.scheme}, ${draft.verdict.name}, ${findings.size} finding(s)).",
                checksRunCount = draft.checksRun.size,
                checksSkippedCount = draft.checksNotRun.size,
                findingsCount = findings.size,
                resultRefKind = "URL_SCAN",
                resultRefId = scanId
            )

            Outcome.Success(record)
        } catch (ce: CancellationException) {
            operationRecorder.cancelOperation(
                handle = opHandle,
                summaryCode = "URL_ANALYSIS_CANCELLED",
                summaryText = "Link check was cancelled."
            )
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.URL_ANALYSIS_FAILED,
                summaryText = "Link analysis failed.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Link check failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}")
            )
        }
    }
}

class ObserveUrlScansUseCase(
    private val repository: UrlScanRepository
) {
    operator fun invoke(limit: Int = 50): Flow<List<UrlScanRecord>> =
        repository.observeRecentScans(limit)
}

class DeleteUrlScanUseCase(
    private val repository: UrlScanRepository,
    private val dispatchers: DispatcherProvider,
    private val auditLogRepository: AuditLogRepository? = null
) {
    suspend operator fun invoke(scanId: String) = withContext(dispatchers.io) {
        repository.deleteScan(scanId)
        runCatching {
            auditLogRepository?.append(
                actor = "USER",
                action = "URL_SCAN_DELETED",
                targetKind = "URL_SCAN",
                targetId = scanId
            )
        }
    }
}
