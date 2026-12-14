package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.AppPermissionEntity
import com.example.sentinel.data.local.db.entity.AppSnapshotEntity
import com.example.sentinel.data.local.db.entity.DeviceAuditEntity
import com.example.sentinel.data.local.db.entity.EventEvidenceEntity
import com.example.sentinel.data.local.db.entity.FindingEntity
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.local.db.entity.IndicatorOccurrenceEntity
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import com.example.sentinel.domain.repository.DeviceAuditRepository
import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.device.AppPermissionSnapshot
import com.example.sentinel.engine.device.AppSnapshot
import com.example.sentinel.engine.device.AppSpecialAccessSnapshot
import com.example.sentinel.engine.device.DeviceAuditDiff
import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.device.DeviceAuditSummary
import com.example.sentinel.engine.device.DevicePostureCheck
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.device.PermissionCategory
import com.example.sentinel.engine.device.PostureCheckState
import com.example.sentinel.engine.device.SpecialAccessState
import com.example.sentinel.engine.device.SpecialAccessType
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.IndicatorType
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import org.json.JSONArray
import org.json.JSONObject

class RoomDeviceAuditRepository(
    private val database: SentinelDatabase
) : DeviceAuditRepository {

    private val auditDao = database.deviceAuditDao()
    private val findingDao = database.findingDao()
    private val indicatorDao = database.indicatorDao()
    private val eventDao = database.securityEventDao()

    override fun observeLatestAudit(): Flow<DeviceAuditRecord?> {
        return auditDao.observeLatestAudit().map { entity ->
            entity?.let { hydrateAudit(it) }
        }
    }

    override fun observeAuditHistory(limit: Int): Flow<List<DeviceAuditSummary>> {
        return auditDao.observeAuditHistory(limit).map { list ->
            list.map { it.toSummary() }
        }
    }

    override fun observeAuditById(auditId: String): Flow<DeviceAuditRecord?> {
        return auditDao.observeAuditById(auditId).map { entity ->
            entity?.let { hydrateAudit(it) }
        }
    }

    override fun observePreviousAudit(beforeCompletedAtUtcMs: Long): Flow<DeviceAuditRecord?> {
        return auditDao.observePreviousAudit(beforeCompletedAtUtcMs).map { entity ->
            entity?.let { hydrateAudit(it) }
        }
    }

    override fun observeAuditCount(): Flow<Int> = auditDao.observeAuditCount()

    override fun observeAuditTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = auditDao.observeAuditTimestampsInRange(sinceUtcMs, untilExclusiveUtcMs)

    override suspend fun getLatestAudit(): DeviceAuditRecord? {
        return auditDao.getLatestAudit()?.let { hydrateAudit(it) }
    }

    override suspend fun saveAuditBundle(
        record: DeviceAuditRecord,
        securityEvent: SecurityEvent
    ) {
        database.withTransaction {
            auditDao.insertAudit(record.toEntity())

            val snapshotEntities = mutableListOf<AppSnapshotEntity>()
            val permissionEntities = mutableListOf<AppPermissionEntity>()

            for (app in record.apps) {
                val snapshotId = Ulid.generate(record.completedAtUtcMs)
                snapshotEntities += AppSnapshotEntity(
                    id = snapshotId,
                    auditId = record.id,
                    packageName = app.packageName,
                    appName = app.appName,
                    versionName = app.versionName,
                    versionCode = app.versionCode,
                    isSystemApp = app.isSystemApp,
                    targetSdk = app.targetSdk,
                    minSdk = app.minSdk,
                    installedAtUtcMs = app.installedAtUtcMs,
                    updatedAtUtcMs = app.updatedAtUtcMs,
                    installerPackage = app.installerPackage,
                    signingCertSha256 = app.signingCertSha256,
                    isDebuggable = app.isDebuggable,
                    specialAccessJson = encodeSpecialAccess(app.specialAccess)
                )
                for (perm in app.permissions) {
                    permissionEntities += AppPermissionEntity(
                        appSnapshotId = snapshotId,
                        permissionName = perm.permissionName,
                        category = perm.category.name,
                        requested = perm.requested,
                        granted = perm.granted,
                        isSensitive = perm.isSensitive
                    )
                }

                // Register package name and signing cert in shared indicator table
                upsertIndicator(
                    type = IndicatorType.PACKAGE_NAME,
                    valueNorm = app.packageName.lowercase(),
                    subjectId = record.id,
                    context = if (app.isSystemApp) "SYSTEM_APP" else "USER_APP",
                    seenAt = record.completedAtUtcMs
                )
                app.signingCertSha256?.takeIf { it.isNotBlank() }?.let { cert ->
                    upsertIndicator(
                        type = IndicatorType.CERT_SHA256,
                        valueNorm = cert.lowercase(),
                        subjectId = record.id,
                        context = "APP_SIGNER:${app.packageName}",
                        seenAt = record.completedAtUtcMs
                    )
                }
            }

            if (snapshotEntities.isNotEmpty()) {
                auditDao.insertAppSnapshots(snapshotEntities)
            }
            if (permissionEntities.isNotEmpty()) {
                auditDao.insertAppPermissions(permissionEntities)
            }
            if (record.findings.isNotEmpty()) {
                findingDao.insertAll(record.findings.map { it.toEntity() })
            }

            eventDao.resolvePriorDeviceAlerts(
                exceptEventId = securityEvent.id,
                updatedAtUtcMs = record.completedAtUtcMs
            )
            eventDao.insertEvent(securityEvent.toEventEntity())
            eventDao.insertEventEvidence(
                EventEvidenceEntity(
                    eventId = securityEvent.id,
                    refKind = "DEVICE_AUDIT",
                    refId = record.id,
                    role = "PRIMARY"
                )
            )

            // Enforce DATABASE_SCHEMA.md §5 retention baseline: keep latest 10 device audits
            val allIds = auditDao.getAllAuditIdsNewestFirst()
            if (allIds.size > MAX_RETAINED_AUDITS) {
                val toPrune = allIds.drop(MAX_RETAINED_AUDITS)
                findingDao.deleteBySubjects("DEVICE_AUDIT", toPrune)
                indicatorDao.deleteOccurrencesBySubjects("DEVICE_AUDIT", toPrune)
                auditDao.deleteAuditsByIds(toPrune)
            }
        }
    }

    private suspend fun upsertIndicator(
        type: IndicatorType,
        valueNorm: String,
        subjectId: String,
        context: String,
        seenAt: Long
    ) {
        val existing = indicatorDao.findByTypeAndValue(type.name, valueNorm)
        val indicatorId = if (existing != null) {
            indicatorDao.touchLastSeen(existing.id, seenAt)
            existing.id
        } else {
            indicatorDao.insertIndicator(
                IndicatorEntity(
                    type = type.name,
                    valueNorm = valueNorm,
                    firstSeenUtcMs = seenAt,
                    lastSeenUtcMs = seenAt
                )
            )
        }
        if (indicatorId > 0L) {
            indicatorDao.insertOccurrence(
                IndicatorOccurrenceEntity(
                    indicatorId = indicatorId,
                    subjectKind = "DEVICE_AUDIT",
                    subjectId = subjectId,
                    context = context,
                    byteOffset = null,
                    observedAtUtcMs = seenAt
                )
            )
        }
    }

    private suspend fun hydrateAudit(entity: DeviceAuditEntity): DeviceAuditRecord {
        val snapshotRows = auditDao.getAppSnapshotsForAudit(entity.id)
        val permissionRows = auditDao.getPermissionsForAudit(entity.id)
            .groupBy { it.appSnapshotId }
        val findingRows = findingDao.findBySubject("DEVICE_AUDIT", entity.id)

        val apps = snapshotRows.map { snap ->
            val perms = permissionRows[snap.id].orEmpty().map { p ->
                AppPermissionSnapshot(
                    permissionName = p.permissionName,
                    category = PermissionCategory.entries.firstOrNull { it.name == p.category }
                        ?: PermissionCategory.OTHER,
                    requested = p.requested,
                    granted = p.granted,
                    isSensitive = p.isSensitive
                )
            }
            AppSnapshot(
                packageName = snap.packageName,
                appName = snap.appName,
                versionName = snap.versionName,
                versionCode = snap.versionCode,
                isSystemApp = snap.isSystemApp,
                targetSdk = snap.targetSdk,
                minSdk = snap.minSdk,
                installedAtUtcMs = snap.installedAtUtcMs,
                updatedAtUtcMs = snap.updatedAtUtcMs,
                installerPackage = snap.installerPackage,
                signingCertSha256 = snap.signingCertSha256,
                isDebuggable = snap.isDebuggable,
                permissions = perms,
                specialAccess = decodeSpecialAccess(snap.specialAccessJson)
            )
        }

        return DeviceAuditRecord(
            id = entity.id,
            startedAtUtcMs = entity.startedAtUtcMs,
            completedAtUtcMs = entity.completedAtUtcMs,
            completeness = InventoryCompleteness.entries.firstOrNull { it.name == entity.completeness }
                ?: InventoryCompleteness.UNAVAILABLE,
            completenessReason = entity.completenessReason,
            androidVersion = entity.androidVersion,
            apiLevel = entity.apiLevel,
            securityPatch = entity.securityPatch,
            screenLockSecure = entity.screenLockSecure,
            biometricStatus = entity.biometricStatus,
            postureChecks = decodePostureChecks(entity.postureChecksJson),
            apps = apps,
            findings = findingRows.map { it.toDeviceFindingDomain() },
            diff = entity.diffJson?.let { decodeDiff(it) }
        )
    }

    private fun DeviceAuditRecord.toEntity(): DeviceAuditEntity = DeviceAuditEntity(
        id = id,
        startedAtUtcMs = startedAtUtcMs,
        completedAtUtcMs = completedAtUtcMs,
        completeness = completeness.name,
        completenessReason = completenessReason,
        androidVersion = androidVersion,
        apiLevel = apiLevel,
        securityPatch = securityPatch,
        screenLockSecure = screenLockSecure,
        biometricStatus = biometricStatus,
        appsReviewedCount = apps.size,
        findingsCount = findings.size,
        attentionFindingCount = attentionFindingCount,
        specialAccessAppsCount = specialAccessAppsCount,
        postureChecksJson = encodePostureChecks(postureChecks),
        diffJson = diff?.let { encodeDiff(it) }
    )

    private fun DeviceAuditEntity.toSummary(): DeviceAuditSummary = DeviceAuditSummary(
        id = id,
        completedAtUtcMs = completedAtUtcMs,
        completeness = InventoryCompleteness.entries.firstOrNull { it.name == completeness }
            ?: InventoryCompleteness.UNAVAILABLE,
        appsReviewedCount = appsReviewedCount,
        findingsCount = findingsCount,
        attentionFindingCount = attentionFindingCount,
        specialAccessAppsCount = specialAccessAppsCount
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
        evidenceJson = encodeEvidenceList(evidence),
        ruleId = ruleId,
        engineVersion = engineVersion,
        createdAtUtcMs = createdAtUtcMs
    )

    private fun FindingEntity.toDeviceFindingDomain(): Finding {
        val sev = Severity.entries.firstOrNull { it.name == severity } ?: Severity.INFO
        val conf = Confidence.entries.firstOrNull { it.name == confidence } ?: Confidence.LOW
        val cat = FindingCategory.entries.firstOrNull { it.name == category } ?: FindingCategory.CAPABILITY
        val evClass = EvidenceClass.entries.firstOrNull { it.name == evidenceClass } ?: EvidenceClass.OBSERVATION
        val mod = SourceModule.entries.firstOrNull { it.name == module } ?: SourceModule.DEVICE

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
            params = decodeStringMap(paramsJson),
            evidence = decodeEvidenceList(evidenceJson, evClass),
            ruleId = ruleId,
            engineVersion = engineVersion,
            createdAtUtcMs = createdAtUtcMs
        )
    }

    private fun SecurityEvent.toEventEntity(): SecurityEventEntity = SecurityEventEntity(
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

    private fun encodePostureChecks(checks: List<DevicePostureCheck>): String {
        val arr = JSONArray()
        for (c in checks) {
            val obj = JSONObject()
            obj.put("id", c.id)
            obj.put("title", c.title)
            obj.put("valueLabel", c.valueLabel)
            obj.put("state", c.state.name)
            obj.put("explanation", c.explanation)
            if (c.remediation != null) obj.put("remediation", c.remediation)
            arr.put(obj)
        }
        return arr.toString()
    }

    private fun decodePostureChecks(json: String): List<DevicePostureCheck> {
        return runCatching {
            val arr = JSONArray(json)
            (0 until arr.length()).map { i ->
                val obj = arr.getJSONObject(i)
                DevicePostureCheck(
                    id = obj.optString("id"),
                    title = obj.optString("title"),
                    valueLabel = obj.optString("valueLabel"),
                    state = PostureCheckState.entries.firstOrNull { it.name == obj.optString("state") }
                        ?: PostureCheckState.INFO,
                    explanation = obj.optString("explanation"),
                    remediation = if (obj.has("remediation") && !obj.isNull("remediation")) {
                        obj.optString("remediation")
                    } else {
                        null
                    }
                )
            }
        }.getOrDefault(emptyList())
    }

    private fun encodeSpecialAccess(list: List<AppSpecialAccessSnapshot>): String {
        val arr = JSONArray()
        for (item in list) {
            val obj = JSONObject()
            obj.put("type", item.type.name)
            obj.put("state", item.state.name)
            obj.put("detail", item.detail)
            arr.put(obj)
        }
        return arr.toString()
    }

    private fun decodeSpecialAccess(json: String): List<AppSpecialAccessSnapshot> {
        return runCatching {
            val arr = JSONArray(json)
            (0 until arr.length()).mapNotNull { i ->
                val obj = arr.getJSONObject(i)
                val type = SpecialAccessType.entries.firstOrNull { it.name == obj.optString("type") }
                    ?: return@mapNotNull null
                val state = SpecialAccessState.entries.firstOrNull { it.name == obj.optString("state") }
                    ?: SpecialAccessState.UNOBSERVABLE
                AppSpecialAccessSnapshot(
                    type = type,
                    state = state,
                    detail = obj.optString("detail")
                )
            }
        }.getOrDefault(emptyList())
    }

    private fun encodeDiff(diff: DeviceAuditDiff): String {
        val obj = JSONObject()
        obj.put("previousAuditId", diff.previousAuditId)
        obj.put("previousAuditCompletedAtUtcMs", diff.previousAuditCompletedAtUtcMs)
        obj.put("addedPackages", JSONArray(diff.addedPackages))
        obj.put("removedPackages", JSONArray(diff.removedPackages))
        obj.put("newlyGrantedPermissionsCount", diff.newlyGrantedPermissionsCount)
        obj.put("newFindingsCount", diff.newFindingsCount)
        obj.put("resolvedFindingsCount", diff.resolvedFindingsCount)
        return obj.toString()
    }

    private fun decodeDiff(json: String): DeviceAuditDiff? {
        return runCatching {
            val obj = JSONObject(json)
            val addedArr = obj.optJSONArray("addedPackages") ?: JSONArray()
            val removedArr = obj.optJSONArray("removedPackages") ?: JSONArray()
            DeviceAuditDiff(
                previousAuditId = obj.optString("previousAuditId"),
                previousAuditCompletedAtUtcMs = obj.optLong("previousAuditCompletedAtUtcMs"),
                addedPackages = (0 until addedArr.length()).map { addedArr.optString(it) },
                removedPackages = (0 until removedArr.length()).map { removedArr.optString(it) },
                newlyGrantedPermissionsCount = obj.optInt("newlyGrantedPermissionsCount"),
                newFindingsCount = obj.optInt("newFindingsCount"),
                resolvedFindingsCount = obj.optInt("resolvedFindingsCount")
            )
        }.getOrNull()
    }

    private fun encodeEvidenceList(list: List<Evidence>): String {
        val arr = JSONArray()
        for (ev in list) {
            val obj = JSONObject()
            obj.put("class", ev.evidenceClass.name)
            obj.put("label", ev.label)
            obj.put("value", ev.value)
            arr.put(obj)
        }
        return arr.toString()
    }

    private fun decodeEvidenceList(json: String, fallbackClass: EvidenceClass): List<Evidence> {
        return runCatching {
            val arr = JSONArray(json)
            (0 until arr.length()).map { i ->
                val obj = arr.getJSONObject(i)
                val evClass = EvidenceClass.entries.firstOrNull { it.name == obj.optString("class") }
                    ?: fallbackClass
                Evidence(
                    evidenceClass = evClass,
                    label = obj.optString("label", "Evidence"),
                    value = if (obj.isNull("value")) null else obj.optString("value")
                )
            }
        }.getOrDefault(
            listOf(Evidence(evidenceClass = fallbackClass, label = "Evidence", value = json))
        )
    }

    private fun decodeStringMap(json: String): Map<String, String> {
        return runCatching {
            val obj = JSONObject(json)
            val result = mutableMapOf<String, String>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                result[k] = obj.optString(k)
            }
            result
        }.getOrDefault(emptyMap())
    }

    companion object {
        private const val MAX_RETAINED_AUDITS = 10
    }
}
