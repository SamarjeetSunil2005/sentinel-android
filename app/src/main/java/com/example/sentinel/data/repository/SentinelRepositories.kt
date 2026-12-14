package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.dao.FileAnalysisWithSample
import com.example.sentinel.data.local.db.entity.EventEvidenceEntity
import com.example.sentinel.data.local.db.entity.FileAnalysisEntity
import com.example.sentinel.data.local.db.entity.FileSampleEntity
import com.example.sentinel.data.local.db.entity.FindingEntity
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.local.db.entity.IndicatorOccurrenceEntity
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.entity.WipeReport
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.CaseRepository
import com.example.sentinel.domain.repository.EventRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.MaintenanceRepository
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.file.ApkDeepAnalysisJson
import com.example.sentinel.engine.file.ApkDeepAnalysisReport
import com.example.sentinel.engine.file.ExtractedIoc
import com.example.sentinel.engine.file.ExtractedIocType
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.LayeredFileClassification
import com.example.sentinel.engine.file.MiniJsonParser
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.file.StructureValidationState
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.CaseStatus
import com.example.sentinel.engine.model.CaseSummary
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.IndicatorType
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private const val CHECK_SEPARATOR = "\u001F"

class RoomFileAnalysisRepository(
    private val database: SentinelDatabase,
    private val sampleStore: SampleQuarantineStore
) : FileAnalysisRepository {

    private val fileSleuthDao = database.fileSleuthDao()
    private val findingDao = database.findingDao()
    private val indicatorDao = database.indicatorDao()
    private val eventDao = database.securityEventDao()

    override fun observeRecentAnalyses(limit: Int): Flow<List<FileAnalysisRecord>> {
        return fileSleuthDao.observeRecentAnalyses(limit).map { rows ->
            rows.map { row ->
                val findings = findingDao.findBySubject("FILE_ANALYSIS", row.analysis.id)
                row.toDomain(findings)
            }
        }
    }

    override fun observeAnalysisById(analysisId: String): Flow<FileAnalysisRecord?> {
        return fileSleuthDao.observeAnalysisById(analysisId).map { row ->
            row?.let {
                val findings = findingDao.findBySubject("FILE_ANALYSIS", it.analysis.id)
                it.toDomain(findings)
            }
        }
    }

    override fun observeSampleCount(): Flow<Int> = fileSleuthDao.observeSampleCount()

    override fun observeAnalysisTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = fileSleuthDao.observeAnalysisTimestampsInRange(sinceUtcMs, untilExclusiveUtcMs)

    override suspend fun saveAnalysisBundle(
        record: FileAnalysisRecord,
        securityEvent: SecurityEvent
    ) {
        var staleQuarantinePath: String? = null
        database.withTransaction {
            val existingSample = fileSleuthDao.findSampleBySha256(record.sample.sha256)
            val resolvedSampleId: String
            if (existingSample != null) {
                resolvedSampleId = existingSample.id
                if (existingSample.storedPath != null &&
                    existingSample.storedPath != record.sample.storedPath
                ) {
                    staleQuarantinePath = existingSample.storedPath
                }
                fileSleuthDao.updateSample(
                    existingSample.copy(
                        detectedType = record.sample.detectedType.name,
                        signatureLabel = record.sample.signatureLabel,
                        magicHexPreview = record.sample.magicHexPreview,
                        detectionConfidence = record.sample.detectionConfidence.name,
                        declaredMime = record.sample.declaredMime ?: existingSample.declaredMime,
                        firstOriginalName = record.sample.firstOriginalName ?: existingSample.firstOriginalName,
                        storedPath = record.sample.storedPath,
                        storedUntilUtcMs = record.sample.storedUntilUtcMs
                    )
                )
            } else {
                resolvedSampleId = record.sample.id
                fileSleuthDao.insertSample(record.sample.toEntity())
            }

            val reportJson = encodeAnalysisReportJson(record)

            fileSleuthDao.insertAnalysis(
                FileAnalysisEntity(
                    id = record.id,
                    sampleId = resolvedSampleId,
                    startedAtUtcMs = record.startedAtUtcMs,
                    completedAtUtcMs = record.completedAtUtcMs,
                    status = record.status.name,
                    verdict = record.verdict.name,
                    isolationMode = record.isolationMode.name,
                    engineVersion = record.engineVersion,
                    rulesetVersion = record.rulesetVersion,
                    checksRunJoined = record.checksRun.joinToString(CHECK_SEPARATOR),
                    checksNotRunJoined = record.checksNotRun.joinToString(CHECK_SEPARATOR),
                    limitsHitJson = CanonicalJson.encodeArray(
                        record.limitsHit.map {
                            mapOf(
                                "kind" to it.kind.name,
                                "limit" to it.limit,
                                "observed" to it.observed,
                                "stage" to it.stage
                            )
                        }
                    ),
                    stageTimingsJson = if (record.stageTimingsMs.isEmpty()) {
                        "{}"
                    } else {
                        CanonicalJson.encodeCanonicalObject(record.stageTimingsMs)
                    },
                    reportJson = reportJson
                )
            )

            if (record.findings.isNotEmpty()) {
                findingDao.insertAll(record.findings.map { it.toEntity() })
            }

            // Record canonical hash indicators and occurrences
            val seenAt = record.completedAtUtcMs ?: record.startedAtUtcMs
            val hashes = listOf(
                IndicatorType.SHA256 to record.sample.sha256,
                IndicatorType.SHA1 to record.sample.sha1,
                IndicatorType.MD5 to record.sample.md5
            )
            for ((type, value) in hashes) {
                val existing = indicatorDao.findByTypeAndValue(type.name, value)
                val indicatorId = if (existing != null) {
                    indicatorDao.touchLastSeen(existing.id, seenAt)
                    existing.id
                } else {
                    indicatorDao.insertIndicator(
                        IndicatorEntity(
                            type = type.name,
                            valueNorm = value,
                            firstSeenUtcMs = seenAt,
                            lastSeenUtcMs = seenAt
                        )
                    )
                }
                if (indicatorId > 0L) {
                    indicatorDao.insertOccurrence(
                        IndicatorOccurrenceEntity(
                            indicatorId = indicatorId,
                            subjectKind = "FILE_ANALYSIS",
                            subjectId = record.id,
                            context = "SAMPLE_HASH",
                            byteOffset = null,
                            observedAtUtcMs = seenAt
                        )
                    )
                }
            }

            eventDao.insertEvent(securityEvent.toEntity())
            eventDao.insertEventEvidence(
                EventEvidenceEntity(
                    eventId = securityEvent.id,
                    refKind = "FILE_ANALYSIS",
                    refId = record.id,
                    role = "PRIMARY"
                )
            )
        }

        // Remove superseded duplicate quarantine copy outside DB transaction
        staleQuarantinePath?.let { sampleStore.deleteQuarantineFile(it) }
    }

    override suspend fun recordExtractedIndicators(
        analysisId: String,
        iocs: List<ExtractedIoc>,
        observedAtUtcMs: Long
    ) {
        if (iocs.isEmpty()) return
        database.withTransaction {
            for (ioc in iocs.take(100)) {
                val indicatorType = when (ioc.type) {
                    ExtractedIocType.URL -> IndicatorType.URL
                    ExtractedIocType.DOMAIN -> IndicatorType.DOMAIN
                    ExtractedIocType.IPV4 -> IndicatorType.IPV4
                    ExtractedIocType.IPV6 -> IndicatorType.IPV6
                    ExtractedIocType.SHA256 -> IndicatorType.SHA256
                    ExtractedIocType.SHA1 -> IndicatorType.SHA1
                    ExtractedIocType.MD5 -> IndicatorType.MD5
                }
                val existing = indicatorDao.findByTypeAndValue(indicatorType.name, ioc.normalizedValue)
                val indicatorId = if (existing != null) {
                    indicatorDao.touchLastSeen(existing.id, observedAtUtcMs)
                    existing.id
                } else {
                    indicatorDao.insertIndicator(
                        IndicatorEntity(
                            type = indicatorType.name,
                            valueNorm = ioc.normalizedValue,
                            firstSeenUtcMs = observedAtUtcMs,
                            lastSeenUtcMs = observedAtUtcMs
                        )
                    )
                }
                if (indicatorId > 0L) {
                    indicatorDao.insertOccurrence(
                        IndicatorOccurrenceEntity(
                            indicatorId = indicatorId,
                            subjectKind = "FILE_ANALYSIS",
                            subjectId = analysisId,
                            context = "EXTRACTED_STRING",
                            byteOffset = ioc.sourceOffset,
                            observedAtUtcMs = observedAtUtcMs
                        )
                    )
                }
            }
        }
    }

    override suspend fun saveDeepApkAnalysisResult(
        analysisId: String,
        updatedRecord: FileAnalysisRecord,
        newFindings: List<Finding>,
        securityEvent: SecurityEvent?
    ) {
        database.withTransaction {
            val reportJson = encodeAnalysisReportJson(updatedRecord)
            fileSleuthDao.insertAnalysis(
                FileAnalysisEntity(
                    id = updatedRecord.id,
                    sampleId = updatedRecord.sample.id,
                    startedAtUtcMs = updatedRecord.startedAtUtcMs,
                    completedAtUtcMs = updatedRecord.completedAtUtcMs,
                    status = updatedRecord.status.name,
                    verdict = updatedRecord.verdict.name,
                    isolationMode = updatedRecord.isolationMode.name,
                    engineVersion = updatedRecord.engineVersion,
                    rulesetVersion = updatedRecord.rulesetVersion,
                    checksRunJoined = updatedRecord.checksRun.joinToString(CHECK_SEPARATOR),
                    checksNotRunJoined = updatedRecord.checksNotRun.joinToString(CHECK_SEPARATOR),
                    limitsHitJson = CanonicalJson.encodeArray(
                        updatedRecord.limitsHit.map {
                            mapOf(
                                "kind" to it.kind.name,
                                "limit" to it.limit,
                                "observed" to it.observed,
                                "stage" to it.stage
                            )
                        }
                    ),
                    stageTimingsJson = if (updatedRecord.stageTimingsMs.isEmpty()) {
                        "{}"
                    } else {
                        CanonicalJson.encodeCanonicalObject(updatedRecord.stageTimingsMs)
                    },
                    reportJson = reportJson
                )
            )
            if (newFindings.isNotEmpty()) {
                findingDao.insertAll(newFindings.map { it.toEntity() })
            }
            if (securityEvent != null) {
                eventDao.deleteEventsForEntity("FILE_ANALYSIS", analysisId)
                eventDao.insertEvent(securityEvent.toEntity())
                eventDao.insertEventEvidence(
                    EventEvidenceEntity(
                        eventId = securityEvent.id,
                        refKind = "FILE_ANALYSIS",
                        refId = analysisId,
                        role = "PRIMARY"
                    )
                )
            }
        }
    }

    override suspend fun recordApkDeepIndicators(
        analysisId: String,
        packageName: String?,
        signerSha256Digests: List<String>,
        extractedIocs: List<ExtractedIoc>,
        observedAtUtcMs: Long
    ) {
        database.withTransaction {
            suspend fun upsert(type: IndicatorType, normValue: String, contextLabel: String) {
                if (normValue.isBlank()) return
                val existing = indicatorDao.findByTypeAndValue(type.name, normValue)
                val indicatorId = if (existing != null) {
                    indicatorDao.touchLastSeen(existing.id, observedAtUtcMs)
                    existing.id
                } else {
                    indicatorDao.insertIndicator(
                        IndicatorEntity(
                            type = type.name,
                            valueNorm = normValue,
                            firstSeenUtcMs = observedAtUtcMs,
                            lastSeenUtcMs = observedAtUtcMs
                        )
                    )
                }
                if (indicatorId > 0L) {
                    indicatorDao.insertOccurrence(
                        IndicatorOccurrenceEntity(
                            indicatorId = indicatorId,
                            subjectKind = "FILE_ANALYSIS",
                            subjectId = analysisId,
                            context = contextLabel,
                            byteOffset = null,
                            observedAtUtcMs = observedAtUtcMs
                        )
                    )
                }
            }

            packageName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }?.let { pkg ->
                upsert(IndicatorType.PACKAGE_NAME, pkg, "APK_MANIFEST")
            }
            for (digest in signerSha256Digests.take(8)) {
                upsert(IndicatorType.CERT_SHA256, digest.trim().lowercase(), "APK_SIGNER_CERT")
            }
            for (ioc in extractedIocs.take(64)) {
                val type = when (ioc.type) {
                    ExtractedIocType.URL -> IndicatorType.URL
                    ExtractedIocType.DOMAIN -> IndicatorType.DOMAIN
                    ExtractedIocType.IPV4 -> IndicatorType.IPV4
                    ExtractedIocType.IPV6 -> IndicatorType.IPV6
                    ExtractedIocType.SHA256 -> IndicatorType.CERT_SHA256
                    ExtractedIocType.SHA1 -> IndicatorType.SHA1
                    ExtractedIocType.MD5 -> IndicatorType.MD5
                }
                upsert(type, ioc.normalizedValue, "APK_DEEP_ANALYSIS")
            }
        }
    }

    override suspend fun getSampleStoredPath(sampleId: String): String? =
        fileSleuthDao.getSampleStoredPath(sampleId)

    override suspend fun clearQuarantineCopy(sampleId: String) {
        fileSleuthDao.clearStoredPath(sampleId)
    }

    override suspend fun deleteSampleAndAnalyses(sampleId: String) {
        database.withTransaction {
            val sha256 = fileSleuthDao.getSampleSha256(sampleId)
            val analysisIds = fileSleuthDao.getAnalysisIdsForSample(sampleId)
            if (analysisIds.isNotEmpty()) {
                findingDao.deleteBySubjects("FILE_ANALYSIS", analysisIds)
                indicatorDao.deleteOccurrencesBySubjects("FILE_ANALYSIS", analysisIds)
                analysisIds.forEach { analysisId ->
                    eventDao.deleteEventsForEntity("FILE_ANALYSIS", analysisId)
                }
            }
            sha256?.let { eventDao.deleteEventsForFileSha256(it) }
            fileSleuthDao.deleteSampleById(sampleId)
        }
    }

    private fun FileSample.toEntity(): FileSampleEntity = FileSampleEntity(
        id = id,
        sha256 = sha256,
        sha1 = sha1,
        md5 = md5,
        sizeBytes = sizeBytes,
        detectedType = detectedType.name,
        signatureLabel = signatureLabel,
        magicHexPreview = magicHexPreview,
        detectionConfidence = detectionConfidence.name,
        declaredMime = declaredMime,
        firstOriginalName = firstOriginalName,
        origin = origin,
        importedAtUtcMs = importedAtUtcMs,
        storedPath = storedPath,
        storedUntilUtcMs = storedUntilUtcMs,
        pinned = pinned
    )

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
                    "class" to it.evidenceClass.name,
                    "label" to it.label,
                    "value" to it.value
                )
            }
        ),
        ruleId = ruleId,
        engineVersion = engineVersion,
        createdAtUtcMs = createdAtUtcMs
    )

    private fun FileAnalysisWithSample.toDomain(findingEntities: List<FindingEntity>): FileAnalysisRecord {
        val detectedType = FileType.entries.firstOrNull { it.name == sample.detectedType }
            ?: FileType.UNKNOWN_BINARY
        val detectionConfidence = Confidence.entries.firstOrNull { it.name == sample.detectionConfidence }
            ?: Confidence.LOW

        val decodedDeepReport = decodeApkDeepReport(analysis.reportJson)
        val decodedLayered = decodedDeepReport?.layeredClassification ?: decodeLayeredClassification(
            reportJson = analysis.reportJson,
            detectedType = detectedType,
            originalFileName = sample.firstOriginalName,
            declaredMime = sample.declaredMime
        )

        return FileAnalysisRecord(
            id = analysis.id,
            sample = FileSample(
                id = sample.id,
                sha256 = sample.sha256,
                sha1 = sample.sha1,
                md5 = sample.md5,
                sizeBytes = sample.sizeBytes,
                detectedType = detectedType,
                signatureLabel = sample.signatureLabel,
                magicHexPreview = sample.magicHexPreview,
                detectionConfidence = detectionConfidence,
                declaredMime = sample.declaredMime,
                firstOriginalName = sample.firstOriginalName,
                origin = sample.origin,
                importedAtUtcMs = sample.importedAtUtcMs,
                storedPath = sample.storedPath,
                storedUntilUtcMs = sample.storedUntilUtcMs,
                pinned = sample.pinned
            ),
            startedAtUtcMs = analysis.startedAtUtcMs,
            completedAtUtcMs = analysis.completedAtUtcMs,
            status = AnalysisStatus.entries.firstOrNull { it.name == analysis.status } ?: AnalysisStatus.COMPLETE,
            verdict = Verdict.entries.firstOrNull { it.name == analysis.verdict } ?: Verdict.UNDETERMINED,
            isolationMode = IsolationMode.entries.firstOrNull { it.name == analysis.isolationMode }
                ?: IsolationMode.RESTRICTED_GENERIC,
            engineVersion = analysis.engineVersion,
            rulesetVersion = analysis.rulesetVersion,
            checksRun = analysis.checksRunJoined.split(CHECK_SEPARATOR).filter { it.isNotBlank() },
            checksNotRun = analysis.checksNotRunJoined.split(CHECK_SEPARATOR).filter { it.isNotBlank() },
            limitsHit = decodedDeepReport?.limitsHit.orEmpty(),
            findings = findingEntities.map { it.toDomain() },
            stageTimingsMs = CanonicalJson.decodeLongMap(analysis.stageTimingsJson),
            layeredClassification = decodedLayered,
            apkDeepReport = decodedDeepReport
        )
    }

    private fun encodeAnalysisReportJson(record: FileAnalysisRecord): String {
        val layered = record.effectiveLayeredClassification()
        return CanonicalJson.encodeObject(
            buildMap {
                put("schema", "sentinel.report/1")
                put("analysisId", record.id)
                put("sampleSha256", record.sample.sha256)
                put("detectedType", record.sample.detectedType.name)
                put("containerFormat", layered.containerFormat.name)
                layered.declaredExtension?.let { put("declaredExtension", it) }
                put("packageFormat", layered.packageFormat.name)
                put("structureValidation", layered.structureValidation.name)
                put("signatureStatus", layered.signatureStatus.name)
                put("verdict", record.verdict.name)
                put("isolationMode", record.isolationMode.name)
                put("checksRun", record.checksRun)
                put("checksNotRun", record.checksNotRun)
                record.apkDeepReport?.let { deep ->
                    put("apkDeepReport", ApkDeepAnalysisJson.toMap(deep))
                }
            }
        )
    }

    @Suppress("UNCHECKED_CAST")
    private fun decodeApkDeepReport(reportJson: String): ApkDeepAnalysisReport? {
        if (!reportJson.contains("\"apkDeepReport\"")) return null
        val root = MiniJsonParser.parseObject(reportJson) ?: return null
        val deepMap = root["apkDeepReport"] as? Map<String, Any?> ?: return null
        return ApkDeepAnalysisJson.fromMap(deepMap)
    }

    private fun decodeLayeredClassification(
        reportJson: String,
        detectedType: FileType,
        originalFileName: String?,
        declaredMime: String?
    ): LayeredFileClassification {
        val fallback = LayeredFileClassification.fromGenericScan(
            detectedType = detectedType,
            originalFileName = originalFileName,
            declaredMime = declaredMime
        )
        fun extractJsonString(key: String): String? {
            val regex = Regex("\"$key\":\"([^\"]*)\"")
            return regex.find(reportJson)?.groupValues?.getOrNull(1)?.takeIf { it.isNotBlank() }
        }
        val pkgName = extractJsonString("packageFormat") ?: return fallback
        val container = extractJsonString("containerFormat")
            ?.let { name -> FileType.entries.firstOrNull { it.name == name } }
            ?: fallback.containerFormat
        val ext = extractJsonString("declaredExtension") ?: fallback.declaredExtension
        val pkg = PackageFormat.entries.firstOrNull { it.name == pkgName } ?: fallback.packageFormat
        val struct = extractJsonString("structureValidation")
            ?.let { name -> StructureValidationState.entries.firstOrNull { it.name == name } }
            ?: fallback.structureValidation
        val sig = extractJsonString("signatureStatus")
            ?.let { name -> SignatureStatus.entries.firstOrNull { it.name == name } }
            ?: fallback.signatureStatus
        return fallback.copy(
            containerFormat = container,
            declaredExtension = ext,
            packageFormat = pkg,
            structureValidation = struct,
            signatureStatus = sig
        )
    }

    private fun FindingEntity.toDomain(): Finding {
        val sev = Severity.entries.firstOrNull { it.name == severity } ?: Severity.INFO
        val conf = Confidence.entries.firstOrNull { it.name == confidence } ?: Confidence.LOW
        val cat = FindingCategory.entries.firstOrNull { it.name == category } ?: FindingCategory.STRUCTURE
        val evClass = EvidenceClass.entries.firstOrNull { it.name == evidenceClass } ?: EvidenceClass.OBSERVATION
        val mod = SourceModule.entries.firstOrNull { it.name == module } ?: SourceModule.FILE

        return Finding(
            id = id,
            code = findingCode,
            catalogVersion = catalogVersion,
            module = mod,
            subjectKind = subjectKind,
            subjectId = subjectId,
            category = cat,
            evidenceClass = evClass,
            title = title,
            explanation = explanation,
            severity = sev,
            confidence = conf,
            params = emptyMap(),
            evidence = listOf(
                Evidence(
                    evidenceClass = evClass,
                    label = "Recorded evidence",
                    value = evidenceJson
                )
            ),
            ruleId = ruleId,
            engineVersion = engineVersion,
            createdAtUtcMs = createdAtUtcMs
        )
    }
}

class RoomEventRepository(
    private val database: SentinelDatabase,
    private val clock: SentinelClock
) : EventRepository {
    private val dao = database.securityEventDao()

    override fun observeRecentEvents(limit: Int): Flow<List<SecurityEvent>> =
        dao.observeRecentEvents(limit).map { list -> list.map { it.toDomain() } }

    override fun observeOpenAlertCount(): Flow<Int> = dao.observeOpenAlertCount()

    override fun observeOpenAlerts(): Flow<List<SecurityEvent>> =
        dao.observeOpenAlerts().map { list -> list.map { it.toDomain() } }

    override fun observeAlertTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = dao.observeAlertTimestampsInRange(sinceUtcMs, untilExclusiveUtcMs)

    override suspend fun recordEvent(
        event: SecurityEvent,
        evidenceRefKind: String?,
        evidenceRefId: String?
    ) {
        database.withTransaction {
            dao.insertEvent(event.toEntity())
            if (evidenceRefKind != null && evidenceRefId != null) {
                dao.insertEventEvidence(
                    EventEvidenceEntity(
                        eventId = event.id,
                        refKind = evidenceRefKind,
                        refId = evidenceRefId,
                        role = "PRIMARY"
                    )
                )
            }
        }
    }

    override suspend fun updateAlertState(eventId: String, state: AlertState) {
        dao.updateAlertState(eventId, state.name, clock.nowUtcMs())
    }
}

class RoomCaseRepository(
    private val database: SentinelDatabase,
    private val clock: SentinelClock = com.example.sentinel.engine.common.SystemSentinelClock(),
    private val auditLogRepository: com.example.sentinel.domain.repository.AuditLogRepository? = null
) : CaseRepository {
    private val dao = database.caseDao()
    private val fileSleuthDao = database.fileSleuthDao()

    override fun observeCases(): Flow<List<CaseSummary>> = dao.observeCases().map { list ->
        list.map { entity -> entity.toSummary(dao.countItemsForCase(entity.id)) }
    }

    override fun observeOpenCaseCount(): Flow<Int> = dao.observeOpenCaseCount()

    override fun observeCaseDetail(
        caseId: String
    ): Flow<com.example.sentinel.engine.cases.CaseDetailRecord?> {
        return kotlinx.coroutines.flow.combine(
            dao.observeCaseById(caseId),
            dao.observeItemsForCase(caseId),
            dao.observeNotesForCase(caseId)
        ) { entity, itemEntities, noteEntities ->
            if (entity == null) {
                null
            } else {
                buildDetailRecord(entity, itemEntities, noteEntities)
            }
        }
    }

    override suspend fun getCaseDetail(
        caseId: String
    ): com.example.sentinel.engine.cases.CaseDetailRecord? {
        val entity = dao.getCaseById(caseId) ?: return null
        val items = dao.getItemsForCase(caseId)
        val notes = dao.getNotesForCase(caseId)
        return buildDetailRecord(entity, items, notes)
    }

    override suspend fun createCase(
        title: String,
        severity: Severity,
        summary: String?,
        initialItem: com.example.sentinel.engine.cases.CaseEvidenceDraft?
    ): com.example.sentinel.core.common.Outcome<CaseSummary> {
        when (val v = com.example.sentinel.engine.cases.CaseLifecycleValidator.validateTitle(title)) {
            is com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Invalid ->
                return com.example.sentinel.core.common.Outcome.Failure(
                    com.example.sentinel.core.common.DomainError.Unexpected(v.reason)
                )
            com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Valid -> Unit
        }
        val cleanTitle = title.trim()
        val cleanSummary = com.example.sentinel.engine.cases.CaseLifecycleValidator.sanitizeSummary(summary)
        val now = clock.nowUtcMs()
        val caseId = com.example.sentinel.engine.common.Ulid.generate(now)

        val entity = com.example.sentinel.data.local.db.entity.CaseEntity(
            id = caseId,
            title = cleanTitle,
            status = CaseStatus.OPEN.name,
            severity = severity.name,
            summary = cleanSummary,
            createdAtUtcMs = now,
            updatedAtUtcMs = now,
            closedAtUtcMs = null
        )

        val itemCount = database.withTransaction {
            dao.insertCase(entity)
            if (initialItem != null) {
                val snap = com.example.sentinel.engine.cases.CaseEvidenceSnapshotBuilder.buildRedactedSnapshot(initialItem)
                val snapJson = com.example.sentinel.engine.cases.CaseEvidenceSnapshotBuilder.encodeSnapshotJson(snap)
                dao.insertCaseItem(
                    com.example.sentinel.data.local.db.entity.CaseItemEntity(
                        caseId = caseId,
                        itemKind = initialItem.itemKind.name,
                        itemId = initialItem.itemId,
                        addedAtUtcMs = now,
                        snapshotJson = snapJson
                    )
                )
                if (initialItem.itemKind == com.example.sentinel.engine.cases.CaseItemKind.FILE_ANALYSIS) {
                    fileSleuthDao.pinSampleForAnalysis(initialItem.itemId)
                }
                1
            } else {
                0
            }
        }

        auditLogRepository?.append(
            actor = "USER",
            action = "CASE_CREATED",
            targetKind = "CASE",
            targetId = caseId,
            details = mapOf(
                "severity" to severity.name,
                "initialItemCount" to itemCount
            )
        )
        return com.example.sentinel.core.common.Outcome.Success(entity.toSummary(itemCount))
    }

    override suspend fun attachItemToCase(
        caseId: String,
        draft: com.example.sentinel.engine.cases.CaseEvidenceDraft
    ): com.example.sentinel.core.common.Outcome<com.example.sentinel.engine.cases.CaseAttachmentResult> {
        val existingCase = dao.getCaseById(caseId)
            ?: return com.example.sentinel.core.common.Outcome.Failure(
                com.example.sentinel.core.common.DomainError.StorageUnavailable("Case not found.")
            )
        val now = clock.nowUtcMs()
        val snap = com.example.sentinel.engine.cases.CaseEvidenceSnapshotBuilder.buildRedactedSnapshot(draft)
        val snapJson = com.example.sentinel.engine.cases.CaseEvidenceSnapshotBuilder.encodeSnapshotJson(snap)

        val rowId = database.withTransaction {
            val inserted = dao.insertCaseItem(
                com.example.sentinel.data.local.db.entity.CaseItemEntity(
                    caseId = existingCase.id,
                    itemKind = draft.itemKind.name,
                    itemId = draft.itemId,
                    addedAtUtcMs = now,
                    snapshotJson = snapJson
                )
            )
            if (inserted > 0L) {
                if (draft.itemKind == com.example.sentinel.engine.cases.CaseItemKind.FILE_ANALYSIS) {
                    fileSleuthDao.pinSampleForAnalysis(draft.itemId)
                }
                dao.touchCaseUpdatedAt(existingCase.id, now)
            }
            inserted
        }

        return if (rowId <= 0L) {
            com.example.sentinel.core.common.Outcome.Success(
                com.example.sentinel.engine.cases.CaseAttachmentResult.AlreadyAttached(existingCase.id)
            )
        } else {
            auditLogRepository?.append(
                actor = "USER",
                action = "CASE_ITEM_ATTACHED",
                targetKind = "CASE",
                targetId = existingCase.id,
                details = mapOf(
                    "itemKind" to draft.itemKind.name,
                    "itemId" to draft.itemId
                )
            )
            com.example.sentinel.core.common.Outcome.Success(
                com.example.sentinel.engine.cases.CaseAttachmentResult.Attached(
                    caseId = existingCase.id,
                    itemRowId = rowId
                )
            )
        }
    }

    override suspend fun removeItemFromCase(
        caseId: String,
        caseItemId: Long
    ): com.example.sentinel.core.common.Outcome<Boolean> {
        val now = clock.nowUtcMs()
        val removed = database.withTransaction {
            val count = dao.deleteCaseItemById(caseId, caseItemId)
            if (count > 0) {
                dao.touchCaseUpdatedAt(caseId, now)
            }
            count > 0
        }
        if (removed) {
            auditLogRepository?.append(
                actor = "USER",
                action = "CASE_ITEM_REMOVED",
                targetKind = "CASE",
                targetId = caseId,
                details = mapOf("caseItemRowId" to caseItemId)
            )
        }
        return com.example.sentinel.core.common.Outcome.Success(removed)
    }

    override suspend fun appendNote(
        caseId: String,
        body: String,
        supersedesNoteId: Long?
    ): com.example.sentinel.core.common.Outcome<com.example.sentinel.engine.cases.CaseNoteRecord> {
        when (val v = com.example.sentinel.engine.cases.CaseLifecycleValidator.validateNoteBody(body)) {
            is com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Invalid ->
                return com.example.sentinel.core.common.Outcome.Failure(
                    com.example.sentinel.core.common.DomainError.Unexpected(v.reason)
                )
            com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Valid -> Unit
        }
        val existingCase = dao.getCaseById(caseId)
            ?: return com.example.sentinel.core.common.Outcome.Failure(
                com.example.sentinel.core.common.DomainError.StorageUnavailable("Case not found.")
            )

        if (supersedesNoteId != null) {
            val targetExists = dao.getNotesForCase(caseId).any { it.id == supersedesNoteId }
            if (!targetExists) {
                return com.example.sentinel.core.common.Outcome.Failure(
                    com.example.sentinel.core.common.DomainError.Unexpected("Original note not found in this case.")
                )
            }
        }

        val now = clock.nowUtcMs()
        val cleanBody = body.trim()
        val rowId = database.withTransaction {
            val id = dao.insertCaseNote(
                com.example.sentinel.data.local.db.entity.CaseNoteEntity(
                    caseId = existingCase.id,
                    body = cleanBody,
                    createdAtUtcMs = now,
                    supersedesNoteId = supersedesNoteId
                )
            )
            dao.touchCaseUpdatedAt(existingCase.id, now)
            id
        }
        auditLogRepository?.append(
            actor = "USER",
            action = if (supersedesNoteId == null) "CASE_NOTE_ADDED" else "CASE_NOTE_SUPERSEDED",
            targetKind = "CASE",
            targetId = existingCase.id,
            details = mapOf(
                "noteId" to rowId,
                "supersedesNoteId" to (supersedesNoteId ?: 0L)
            )
        )
        return com.example.sentinel.core.common.Outcome.Success(
            com.example.sentinel.engine.cases.CaseNoteRecord(
                id = rowId,
                caseId = existingCase.id,
                body = cleanBody,
                createdAtUtcMs = now,
                supersedesNoteId = supersedesNoteId,
                isSuperseded = false
            )
        )
    }

    override suspend fun updateCaseStatus(
        caseId: String,
        newStatus: CaseStatus
    ): com.example.sentinel.core.common.Outcome<CaseSummary> {
        val current = dao.getCaseById(caseId)
            ?: return com.example.sentinel.core.common.Outcome.Failure(
                com.example.sentinel.core.common.DomainError.StorageUnavailable("Case not found.")
            )
        val currentStatus = CaseStatus.entries.firstOrNull { it.name == current.status } ?: CaseStatus.OPEN
        when (val v = com.example.sentinel.engine.cases.CaseLifecycleValidator.validateTransition(currentStatus, newStatus)) {
            is com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Invalid ->
                return com.example.sentinel.core.common.Outcome.Failure(
                    com.example.sentinel.core.common.DomainError.Unexpected(v.reason)
                )
            com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Valid -> Unit
        }
        val now = clock.nowUtcMs()
        val closedAt = when (newStatus) {
            CaseStatus.CLOSED -> now
            CaseStatus.ARCHIVED -> current.closedAtUtcMs ?: now
            CaseStatus.OPEN, CaseStatus.IN_PROGRESS -> null
        }
        val updated = current.copy(
            status = newStatus.name,
            updatedAtUtcMs = now,
            closedAtUtcMs = closedAt
        )
        dao.updateCase(updated)
        auditLogRepository?.append(
            actor = "USER",
            action = "CASE_STATUS_CHANGED",
            targetKind = "CASE",
            targetId = caseId,
            details = mapOf(
                "from" to currentStatus.name,
                "to" to newStatus.name
            )
        )
        return com.example.sentinel.core.common.Outcome.Success(
            updated.toSummary(dao.countItemsForCase(caseId))
        )
    }

    override suspend fun updateCaseDetails(
        caseId: String,
        title: String,
        severity: Severity,
        summary: String?
    ): com.example.sentinel.core.common.Outcome<CaseSummary> {
        when (val v = com.example.sentinel.engine.cases.CaseLifecycleValidator.validateTitle(title)) {
            is com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Invalid ->
                return com.example.sentinel.core.common.Outcome.Failure(
                    com.example.sentinel.core.common.DomainError.Unexpected(v.reason)
                )
            com.example.sentinel.engine.cases.CaseLifecycleValidator.ValidationResult.Valid -> Unit
        }
        val current = dao.getCaseById(caseId)
            ?: return com.example.sentinel.core.common.Outcome.Failure(
                com.example.sentinel.core.common.DomainError.StorageUnavailable("Case not found.")
            )
        val updated = current.copy(
            title = title.trim(),
            severity = severity.name,
            summary = com.example.sentinel.engine.cases.CaseLifecycleValidator.sanitizeSummary(summary),
            updatedAtUtcMs = clock.nowUtcMs()
        )
        dao.updateCase(updated)
        auditLogRepository?.append(
            actor = "USER",
            action = "CASE_DETAILS_UPDATED",
            targetKind = "CASE",
            targetId = caseId,
            details = mapOf("severity" to severity.name)
        )
        return com.example.sentinel.core.common.Outcome.Success(
            updated.toSummary(dao.countItemsForCase(caseId))
        )
    }

    override suspend fun deleteCase(caseId: String): com.example.sentinel.core.common.Outcome<Boolean> {
        val deleted = dao.deleteCaseById(caseId) > 0
        if (deleted) {
            auditLogRepository?.append(
                actor = "USER",
                action = "CASE_DELETED",
                targetKind = "CASE",
                targetId = caseId,
                details = mapOf("originalEvidencePreserved" to true)
            )
        }
        return com.example.sentinel.core.common.Outcome.Success(deleted)
    }

    private suspend fun buildDetailRecord(
        entity: com.example.sentinel.data.local.db.entity.CaseEntity,
        itemEntities: List<com.example.sentinel.data.local.db.entity.CaseItemEntity>,
        noteEntities: List<com.example.sentinel.data.local.db.entity.CaseNoteEntity>
    ): com.example.sentinel.engine.cases.CaseDetailRecord {
        val supersededIds = noteEntities.mapNotNull { it.supersedesNoteId }.toSet()
        val items = itemEntities.map { row ->
            val kind = com.example.sentinel.engine.cases.CaseItemKind.entries
                .firstOrNull { it.name == row.itemKind }
                ?: com.example.sentinel.engine.cases.CaseItemKind.SECURITY_EVENT
            val snapshot = com.example.sentinel.engine.cases.CaseEvidenceSnapshotBuilder.decodeSnapshotJson(
                json = row.snapshotJson,
                fallbackKind = kind,
                fallbackItemId = row.itemId,
                fallbackObservedAtUtcMs = row.addedAtUtcMs
            )
            val exists = checkSourceExists(kind, row.itemId)
            com.example.sentinel.engine.cases.CaseItemRecord(
                id = row.id,
                caseId = row.caseId,
                itemKind = kind,
                itemId = row.itemId,
                addedAtUtcMs = row.addedAtUtcMs,
                snapshotJson = row.snapshotJson,
                snapshot = snapshot,
                sourceStillExists = exists
            )
        }
        val notes = noteEntities.map { row ->
            com.example.sentinel.engine.cases.CaseNoteRecord(
                id = row.id,
                caseId = row.caseId,
                body = row.body,
                createdAtUtcMs = row.createdAtUtcMs,
                supersedesNoteId = row.supersedesNoteId,
                isSuperseded = row.id in supersededIds
            )
        }
        return com.example.sentinel.engine.cases.CaseDetailRecord(
            summary = entity.toSummary(items.size),
            closedAtUtcMs = entity.closedAtUtcMs,
            items = items,
            notes = notes
        )
    }

    private suspend fun checkSourceExists(
        kind: com.example.sentinel.engine.cases.CaseItemKind,
        itemId: String
    ): Boolean = when (kind) {
        com.example.sentinel.engine.cases.CaseItemKind.FILE_ANALYSIS -> dao.countFileAnalysisById(itemId) > 0
        com.example.sentinel.engine.cases.CaseItemKind.URL_SCAN -> dao.countUrlScanById(itemId) > 0
        com.example.sentinel.engine.cases.CaseItemKind.DEVICE_AUDIT -> dao.countDeviceAuditById(itemId) > 0
        com.example.sentinel.engine.cases.CaseItemKind.DNS_OBSERVATION -> dao.countDnsObservationById(itemId) > 0
        com.example.sentinel.engine.cases.CaseItemKind.SECURITY_EVENT -> dao.countSecurityEventById(itemId) > 0
    }

    private fun com.example.sentinel.data.local.db.entity.CaseEntity.toSummary(itemCount: Int): CaseSummary =
        CaseSummary(
            id = id,
            title = title,
            status = CaseStatus.entries.firstOrNull { it.name == status } ?: CaseStatus.OPEN,
            severity = Severity.entries.firstOrNull { it.name == severity } ?: Severity.INFO,
            summary = summary,
            itemCount = itemCount,
            createdAtUtcMs = createdAtUtcMs,
            updatedAtUtcMs = updatedAtUtcMs
        )
}

/**
 * Audit H-03 / D-042 Complete Wipe implementation:
 * Erases all quarantine files, clears all Room tables, and resets DataStore preferences.
 * No local audit record survives a full wipe.
 */
class LocalMaintenanceRepository(
    private val database: SentinelDatabase,
    private val sampleStore: SampleQuarantineStore,
    private val settingsRepository: SettingsRepository,
    private val diagnosticsPlatformBridge: com.example.sentinel.domain.repository.DiagnosticsPlatformBridge? = null
) : MaintenanceRepository {
    override suspend fun wipeAllLocalData(): WipeReport {
        val filesDeleted = sampleStore.deleteAllQuarantineFiles()
        diagnosticsPlatformBridge?.clearCachedExports()
        database.clearAllTables()
        settingsRepository.resetToDefaults()
        return WipeReport(
            quarantineFilesDeleted = filesDeleted,
            databaseCleared = true,
            settingsReset = true
        )
    }
}

private fun SecurityEvent.toEntity(): SecurityEventEntity = SecurityEventEntity(
    id = id,
    type = type,
    sourceModule = sourceModule.name,
    occurredAtUtcMs = occurredAtUtcMs,
    lastOccurredAtUtcMs = lastOccurredAtUtcMs,
    recordedAtUtcMs = recordedAtUtcMs,
    occurrenceCount = occurrenceCount,
    severity = severity.name,
    confidence = confidence.name,
    summary = summary,
    summaryParamsJson = CanonicalJson.encodeObject(mapOf("summary" to summary)),
    entityKind = entityKind,
    entityRef = entityRef,
    provenanceJson = CanonicalJson.encodeObject(mapOf("tool" to "sentinel", "mode" to mode.name)),
    mode = mode.name,
    alertState = alertState.name,
    alertUpdatedAtUtcMs = null,
    dedupeKey = dedupeKey
)

private fun SecurityEventEntity.toDomain(): SecurityEvent = SecurityEvent(
    id = id,
    type = type,
    sourceModule = SourceModule.entries.firstOrNull { it.name == sourceModule } ?: SourceModule.SYSTEM,
    occurredAtUtcMs = occurredAtUtcMs,
    lastOccurredAtUtcMs = lastOccurredAtUtcMs,
    recordedAtUtcMs = recordedAtUtcMs,
    occurrenceCount = occurrenceCount,
    severity = Severity.entries.firstOrNull { it.name == severity } ?: Severity.INFO,
    confidence = Confidence.entries.firstOrNull { it.name == confidence } ?: Confidence.LOW,
    summary = summary,
    entityKind = entityKind,
    entityRef = entityRef,
    mode = EventMode.entries.firstOrNull { it.name == mode } ?: EventMode.MANUAL,
    alertState = AlertState.entries.firstOrNull { it.name == alertState } ?: AlertState.NONE,
    dedupeKey = dedupeKey
)
