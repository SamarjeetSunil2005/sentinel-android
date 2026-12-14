package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.EventEvidenceEntity
import com.example.sentinel.data.local.db.entity.FindingEntity
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.local.db.entity.IndicatorOccurrenceEntity
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import com.example.sentinel.data.local.db.entity.UrlScanEntity
import com.example.sentinel.domain.repository.ReputationProvider
import com.example.sentinel.domain.repository.UrlScanRepository
import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.IndicatorType
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.url.ReputationHit
import com.example.sentinel.engine.url.SafeFetchSummary
import com.example.sentinel.engine.url.UrlScanRecord
import com.example.sentinel.engine.url.UrlScanSource
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private const val URL_CHECK_SEP = "\u001F"

/**
 * Local offline reputation provider checking saved Room indicators marked MALICIOUS or SUSPICIOUS
 * (such as user-added security blocklist domains). Zero network traffic and zero hardcoded API keys.
 */
class LocalIndicatorReputationProvider(
    private val database: SentinelDatabase
) : ReputationProvider {

    override val providerId: String = "local_security_indicators"
    override val displayName: String = "Local Security List"

    override suspend fun lookup(
        normalizedUrl: String,
        asciiHost: String,
        extractedIp: String?
    ): List<ReputationHit> {
        val dao = database.indicatorDao()
        val netWatchDao = database.netWatchDao()
        val now = System.currentTimeMillis()
        val hits = mutableListOf<ReputationHit>()

        suspend fun checkIndicator(type: IndicatorType, value: String) {
            val entity = dao.findByTypeAndValue(type.name, value) ?: return
            if (entity.aggReputation == "MALICIOUS" || entity.aggReputation == "SUSPICIOUS") {
                val totalSources = netWatchDao.countSourcesForIndicator(entity.id)
                if (totalSources > 0) {
                    val activeConfidence = netWatchDao.getMaxActiveSourceConfidence(entity.id, now)
                        ?: return // All backing indicator_sources are expired or belong to disabled lists
                    hits.add(
                        ReputationHit(
                            providerName = displayName,
                            indicatorValue = value,
                            reputation = entity.aggReputation,
                            confidence = activeConfidence,
                            note = "This ${type.name.lowercase()} matches an active entry in your local Sentinel security blocklist."
                        )
                    )
                } else {
                    hits.add(
                        ReputationHit(
                            providerName = displayName,
                            indicatorValue = value,
                            reputation = entity.aggReputation,
                            confidence = entity.aggConfidence,
                            note = "This ${type.name.lowercase()} matches an entry in your local Sentinel security blocklist."
                        )
                    )
                }
            }
        }

        if (normalizedUrl.isNotBlank()) {
            checkIndicator(IndicatorType.URL, normalizedUrl)
        }
        if (asciiHost.isNotBlank()) {
            // Match exact domain and parent registrable domains
            val parts = asciiHost.lowercase().split('.')
            for (i in 0..(parts.size - 2).coerceAtLeast(0)) {
                val candidate = parts.subList(i, parts.size).joinToString(".")
                if (candidate.contains('.')) {
                    checkIndicator(IndicatorType.DOMAIN, candidate)
                }
            }
        }
        if (!extractedIp.isNullOrBlank()) {
            val ipType = if (extractedIp.contains(':')) IndicatorType.IPV6 else IndicatorType.IPV4
            checkIndicator(ipType, extractedIp)
        }

        return hits.distinctBy { it.indicatorValue }
    }
}

class RoomUrlScanRepository(
    private val database: SentinelDatabase
) : UrlScanRepository {

    private val urlScanDao = database.urlScanDao()
    private val findingDao = database.findingDao()
    private val indicatorDao = database.indicatorDao()
    private val eventDao = database.securityEventDao()

    override fun observeRecentScans(limit: Int): Flow<List<UrlScanRecord>> =
        urlScanDao.observeRecentScans(limit).map { rows ->
            rows.map { entity ->
                val findings = findingDao.findBySubject("URL_SCAN", entity.id).map { it.toDomain() }
                entity.toDomain(findings)
            }
        }

    override fun observeScanCount(): Flow<Int> = urlScanDao.observeScanCount()

    override fun observeScanTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = urlScanDao.observeScanTimestampsInRange(sinceUtcMs, untilExclusiveUtcMs)

    override suspend fun saveScanBundle(
        record: UrlScanRecord,
        extractedDomain: String?,
        extractedIp: String?,
        securityEvent: SecurityEvent
    ) {
        database.withTransaction {
            val sf = record.safeFetchSummary
            urlScanDao.insertScan(
                UrlScanEntity(
                    id = record.id,
                    scannedAtUtcMs = record.scannedAtUtcMs,
                    source = record.source.name,
                    rawUrlRedacted = record.rawUrlRedacted,
                    normalizedUrl = record.normalizedUrl,
                    scheme = record.scheme,
                    host = record.host,
                    asciiHost = record.asciiHost,
                    displayHost = record.displayHost,
                    verdict = record.verdict.name,
                    checksRunJoined = record.checksRun.joinToString(URL_CHECK_SEP),
                    checksNotRunJoined = record.checksNotRun.joinToString(URL_CHECK_SEP),
                    safeFetchAttempted = sf?.attempted == true,
                    safeFetchCompleted = sf?.completed == true,
                    safeFetchBlocked = sf?.blockedByPolicy == true,
                    safeFetchBlockReason = sf?.blockReason,
                    safeFetchFinalUrl = sf?.finalUrl,
                    safeFetchFinalHost = sf?.finalHost,
                    safeFetchResolvedIp = sf?.resolvedIp,
                    safeFetchStatusCode = sf?.httpStatusCode,
                    safeFetchContentType = sf?.contentType,
                    safeFetchPageTitle = sf?.pageTitle,
                    safeFetchError = sf?.errorMessage,
                    isIdn = record.isIdn,
                    isShortener = record.isShortener,
                    isIpLiteral = record.isIpLiteral
                )
            )

            if (record.findings.isNotEmpty()) {
                findingDao.insertAll(record.findings.map { it.toEntity() })
            }

            // Record normalized URL, domain, and IP indicators for cross-module correlation
            val indicators = buildList {
                if (record.rawUrlRedacted.isNotBlank()) {
                    add(IndicatorType.URL to record.rawUrlRedacted)
                }
                if (!extractedDomain.isNullOrBlank()) {
                    add(IndicatorType.DOMAIN to extractedDomain.lowercase())
                }
                if (!extractedIp.isNullOrBlank()) {
                    val ipType = if (extractedIp.contains(':')) IndicatorType.IPV6 else IndicatorType.IPV4
                    add(ipType to extractedIp.lowercase())
                }
                val finalHost = sf?.finalHost
                if (!finalHost.isNullOrBlank() && !finalHost.equals(extractedDomain, ignoreCase = true)) {
                    add(IndicatorType.DOMAIN to finalHost.lowercase())
                }
            }.distinct()

            for ((type, value) in indicators) {
                val existing = indicatorDao.findByTypeAndValue(type.name, value)
                val indicatorId = if (existing != null) {
                    indicatorDao.touchLastSeen(existing.id, record.scannedAtUtcMs)
                    existing.id
                } else {
                    indicatorDao.insertIndicator(
                        IndicatorEntity(
                            type = type.name,
                            valueNorm = value,
                            firstSeenUtcMs = record.scannedAtUtcMs,
                            lastSeenUtcMs = record.scannedAtUtcMs
                        )
                    )
                }
                if (indicatorId > 0L) {
                    indicatorDao.insertOccurrence(
                        IndicatorOccurrenceEntity(
                            indicatorId = indicatorId,
                            subjectKind = "URL_SCAN",
                            subjectId = record.id,
                            context = record.source.name,
                            byteOffset = null,
                            observedAtUtcMs = record.scannedAtUtcMs
                        )
                    )
                }
            }

            eventDao.insertEvent(
                SecurityEventEntity(
                    id = securityEvent.id,
                    type = securityEvent.type,
                    sourceModule = securityEvent.sourceModule.name,
                    occurredAtUtcMs = securityEvent.occurredAtUtcMs,
                    lastOccurredAtUtcMs = securityEvent.lastOccurredAtUtcMs,
                    recordedAtUtcMs = securityEvent.recordedAtUtcMs,
                    occurrenceCount = securityEvent.occurrenceCount,
                    severity = securityEvent.severity.name,
                    confidence = securityEvent.confidence.name,
                    summary = securityEvent.summary,
                    summaryParamsJson = "{}",
                    entityKind = securityEvent.entityKind,
                    entityRef = securityEvent.entityRef,
                    provenanceJson = "{}",
                    mode = securityEvent.mode.name,
                    alertState = securityEvent.alertState.name,
                    alertUpdatedAtUtcMs = null,
                    dedupeKey = securityEvent.dedupeKey
                )
            )
            eventDao.insertEventEvidence(
                EventEvidenceEntity(
                    eventId = securityEvent.id,
                    refKind = "URL_SCAN",
                    refId = record.id,
                    role = "PRIMARY"
                )
            )
        }
    }

    override suspend fun deleteScan(scanId: String) {
        database.withTransaction {
            findingDao.deleteBySubjects("URL_SCAN", listOf(scanId))
            indicatorDao.deleteOccurrencesBySubjects("URL_SCAN", listOf(scanId))
            eventDao.deleteEventsForEntity("URL_SCAN", scanId)
            urlScanDao.deleteById(scanId)
        }
    }

    private fun UrlScanEntity.toDomain(findings: List<Finding>): UrlScanRecord {
        val sf = if (safeFetchAttempted) {
            SafeFetchSummary(
                attempted = true,
                completed = safeFetchCompleted,
                blockedByPolicy = safeFetchBlocked,
                blockReason = safeFetchBlockReason,
                finalUrl = safeFetchFinalUrl,
                finalHost = safeFetchFinalHost,
                resolvedIp = safeFetchResolvedIp,
                httpStatusCode = safeFetchStatusCode,
                contentType = safeFetchContentType,
                pageTitle = safeFetchPageTitle,
                errorMessage = safeFetchError
            )
        } else {
            null
        }
        return UrlScanRecord(
            id = id,
            scannedAtUtcMs = scannedAtUtcMs,
            source = runCatching { UrlScanSource.valueOf(source) }.getOrDefault(UrlScanSource.MANUAL_INPUT),
            rawUrlRedacted = rawUrlRedacted,
            normalizedUrl = normalizedUrl,
            scheme = scheme,
            host = host,
            asciiHost = asciiHost,
            displayHost = displayHost,
            verdict = runCatching { Verdict.valueOf(verdict) }.getOrDefault(Verdict.UNDETERMINED),
            findings = findings,
            checksRun = checksRunJoined.split(URL_CHECK_SEP).filter { it.isNotBlank() },
            checksNotRun = checksNotRunJoined.split(URL_CHECK_SEP).filter { it.isNotBlank() },
            safeFetchSummary = sf,
            isIdn = isIdn,
            isShortener = isShortener,
            isIpLiteral = isIpLiteral
        )
    }

    private fun Finding.toEntity(): FindingEntity = FindingEntity(
        id = id,
        findingCode = code,
        catalogVersion = catalogVersion,
        module = module.name,
        subjectKind = subjectKind,
        subjectId = subjectId,
        category = category.name,
        evidenceClass = evidenceClass.name,
        title = title,
        explanation = explanation,
        severity = severity.name,
        confidence = confidence.name,
        paramsJson = CanonicalJson.encodeObject(params),
        evidenceJson = CanonicalJson.encodeArray(
            evidence.map {
                mapOf(
                    "evidenceClass" to it.evidenceClass.name,
                    "label" to it.label,
                    "value" to (it.value ?: "")
                )
            }
        ),
        ruleId = ruleId,
        engineVersion = engineVersion,
        createdAtUtcMs = createdAtUtcMs
    )

    private fun FindingEntity.toDomain(): Finding {
        val params = parseSimpleMap(paramsJson)
        val parsedClass = runCatching { EvidenceClass.valueOf(evidenceClass) }.getOrDefault(EvidenceClass.HEURISTIC)
        val evList = parseEvidenceList(evidenceJson, parsedClass)
        return Finding(
            id = id,
            code = findingCode,
            catalogVersion = catalogVersion,
            module = runCatching { SourceModule.valueOf(module) }.getOrDefault(SourceModule.URL),
            subjectKind = subjectKind,
            subjectId = subjectId,
            category = runCatching { FindingCategory.valueOf(category) }.getOrDefault(FindingCategory.IDENTITY),
            evidenceClass = runCatching { EvidenceClass.valueOf(evidenceClass) }.getOrDefault(EvidenceClass.HEURISTIC),
            title = title,
            explanation = explanation,
            severity = runCatching { Severity.valueOf(severity) }.getOrDefault(Severity.INFO),
            confidence = runCatching { Confidence.valueOf(confidence) }.getOrDefault(Confidence.MEDIUM),
            params = params,
            evidence = evList,
            ruleId = ruleId,
            engineVersion = engineVersion,
            createdAtUtcMs = createdAtUtcMs
        )
    }

    private fun parseSimpleMap(json: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        val pairRegex = Regex("\"([^\"]+)\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"")
        pairRegex.findAll(json).forEach { m ->
            out[m.groupValues[1]] = m.groupValues[2].replace("\\\"", "\"").replace("\\\\", "\\")
        }
        return out
    }

    private fun parseEvidenceList(json: String, fallbackClass: EvidenceClass): List<Evidence> {
        val out = mutableListOf<Evidence>()
        val objRegex = Regex("\\{[^}]*\\}")
        objRegex.findAll(json).forEach { m ->
            val fields = parseSimpleMap(m.value)
            val label = fields["label"] ?: return@forEach
            val evClass = fields["evidenceClass"]?.let {
                runCatching { EvidenceClass.valueOf(it) }.getOrNull()
            } ?: fallbackClass
            out.add(Evidence(evidenceClass = evClass, label = label, value = fields["value"]?.ifBlank { null }))
        }
        return out
    }
}
