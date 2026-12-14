package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.DnsDomainStatEntity
import com.example.sentinel.data.local.db.entity.DnsObservationEntity
import com.example.sentinel.data.local.db.entity.EventEvidenceEntity
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.local.db.entity.IndicatorListEntity
import com.example.sentinel.data.local.db.entity.IndicatorOccurrenceEntity
import com.example.sentinel.data.local.db.entity.IndicatorSourceEntity
import com.example.sentinel.data.local.db.entity.NetworkTransitionEntity
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import com.example.sentinel.domain.repository.NetWatchRepository
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.intel.CorrelationEngine
import com.example.sentinel.engine.intel.CrossModuleCorrelation
import com.example.sentinel.engine.intel.IndicatorSighting
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.IndicatorType
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.network.DnsDomainStatRecord
import com.example.sentinel.engine.network.DnsObservationRecord
import com.example.sentinel.engine.network.DnsPolicyAction
import com.example.sentinel.engine.network.DnsPolicyDecision
import com.example.sentinel.engine.network.NetworkConnectivitySnapshot
import com.example.sentinel.engine.network.NetworkTransitionRecord
import com.example.sentinel.engine.network.NetworkTransportType
import com.example.sentinel.engine.network.PrivateDnsMode
import com.example.sentinel.engine.network.SecurityBlockedDomain
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private const val USER_SECURITY_BLOCKLIST_ID = "user_security_blocklist"

class RoomNetWatchRepository(
    private val database: SentinelDatabase
) : NetWatchRepository {

    private val netWatchDao = database.netWatchDao()
    private val indicatorDao = database.indicatorDao()
    private val eventDao = database.securityEventDao()

    override fun observeSecurityBlocklist(): Flow<List<SecurityBlockedDomain>> =
        netWatchDao.observeMaliciousDomainIndicators().map { _ ->
            val now = System.currentTimeMillis()
            val activeRows = netWatchDao.getActiveMaliciousDomainIndicators(now)
            val userIds = netWatchDao.getIndicatorIdsForList(USER_SECURITY_BLOCKLIST_ID).toSet()
            activeRows.map { entity ->
                SecurityBlockedDomain(
                    indicatorId = entity.id,
                    domain = entity.valueNorm,
                    sourceLabel = if (entity.id in userIds) "Your security list" else "Local security indicator",
                    addedAtUtcMs = entity.lastSeenUtcMs
                )
            }
        }

    override fun observeRecentDnsObservations(limit: Int): Flow<List<DnsObservationRecord>> =
        netWatchDao.observeDnsObservations(limit).map { rows ->
            rows.map { e ->
                DnsObservationRecord(
                    id = e.id,
                    observedAtUtcMs = e.observedAtUtcMs,
                    domain = e.domainNorm,
                    qtype = e.qtype,
                    action = runCatching { DnsPolicyAction.valueOf(e.action) }.getOrDefault(DnsPolicyAction.ALLOW),
                    matchedRule = e.matchedRule,
                    modeLabel = e.modeLabel
                )
            }
        }

    override fun observeTopDomainStats(limit: Int): Flow<List<DnsDomainStatRecord>> =
        netWatchDao.observeTopDomainStats(limit).map { rows ->
            rows.map { e ->
                DnsDomainStatRecord(
                    domain = e.domainNorm,
                    totalCount = e.totalCount,
                    blockedCount = e.blockedCount,
                    lastSeenUtcMs = e.lastSeenUtcMs
                )
            }
        }

    override fun observeNetworkTransitions(limit: Int): Flow<List<NetworkTransitionRecord>> =
        netWatchDao.observeTransitions(limit).map { rows ->
            rows.map { e ->
                NetworkTransitionRecord(
                    id = e.id,
                    occurredAtUtcMs = e.occurredAtUtcMs,
                    primaryTransport = runCatching { NetworkTransportType.valueOf(e.primaryTransport) }
                        .getOrDefault(NetworkTransportType.OTHER),
                    isMetered = e.isMetered,
                    hasActiveOtherVpn = e.hasActiveOtherVpn,
                    privateDnsMode = runCatching { PrivateDnsMode.valueOf(e.privateDnsMode) }
                        .getOrDefault(PrivateDnsMode.UNKNOWN),
                    dnsServerCount = e.dnsServersJoined.split(',').count { it.isNotBlank() }
                )
            }
        }

    override fun observeCrossModuleCorrelations(): Flow<List<CrossModuleCorrelation>> =
        netWatchDao.observeAllIndicatorSightings().map { rows ->
            val sightings = rows.mapNotNull { r ->
                val type = runCatching { IndicatorType.valueOf(r.type) }.getOrNull() ?: return@mapNotNull null
                IndicatorSighting(
                    indicatorId = r.indicatorId,
                    indicatorType = type,
                    indicatorValue = r.valueNorm,
                    subjectKind = r.subjectKind,
                    subjectId = r.subjectId,
                    observedAtUtcMs = r.observedAtUtcMs,
                    context = r.context
                )
            }
            CorrelationEngine.correlate(sightings)
        }

    override suspend fun recordNetworkSnapshot(snapshot: NetworkConnectivitySnapshot) {
        val dnsJoined = snapshot.dnsServers.joinToString(",")
        val latest = netWatchDao.getLatestTransition()
        val unchanged = latest != null &&
            latest.primaryTransport == snapshot.primaryTransport.name &&
            latest.isConnected == snapshot.isConnected &&
            latest.isMetered == snapshot.isMetered &&
            latest.hasActiveOtherVpn == snapshot.hasActiveOtherVpn &&
            latest.privateDnsMode == snapshot.privateDnsMode.name &&
            latest.dnsServersJoined == dnsJoined
        if (unchanged) return

        netWatchDao.insertTransition(
            NetworkTransitionEntity(
                occurredAtUtcMs = snapshot.observedAtUtcMs,
                primaryTransport = snapshot.primaryTransport.name,
                isConnected = snapshot.isConnected,
                isMetered = snapshot.isMetered,
                hasActiveOtherVpn = snapshot.hasActiveOtherVpn,
                privateDnsMode = snapshot.privateDnsMode.name,
                privateDnsServerName = snapshot.privateDnsServerName,
                dnsServersJoined = dnsJoined
            )
        )
    }

    override suspend fun addUserBlockedDomain(normalizedDomain: String, addedAtUtcMs: Long) {
        database.withTransaction {
            netWatchDao.ensureIndicatorList(
                IndicatorListEntity(
                    id = USER_SECURITY_BLOCKLIST_ID,
                    name = "Your security blocklist",
                    kind = "USER_DEFINED",
                    classification = "SECURITY_MALICIOUS",
                    defaultAction = "BLOCK",
                    reliability = 100,
                    enabled = true,
                    feedUrl = null,
                    etag = null,
                    lastFetchUtcMs = null,
                    lastSuccessUtcMs = null,
                    entryCount = 0,
                    licenseStatus = "USER_OWNED",
                    attribution = "User-managed local security blocklist",
                    apiVersion = "1"
                )
            )
            val existing = indicatorDao.findByTypeAndValue(IndicatorType.DOMAIN.name, normalizedDomain)
            val indicatorId = if (existing != null) {
                netWatchDao.updateIndicatorReputation(existing.id, "MALICIOUS", 100, addedAtUtcMs)
                existing.id
            } else {
                indicatorDao.insertIndicator(
                    IndicatorEntity(
                        type = IndicatorType.DOMAIN.name,
                        valueNorm = normalizedDomain,
                        firstSeenUtcMs = addedAtUtcMs,
                        lastSeenUtcMs = addedAtUtcMs,
                        aggReputation = "MALICIOUS",
                        aggConfidence = 100
                    )
                )
            }
            if (indicatorId > 0L) {
                netWatchDao.upsertIndicatorSource(
                    IndicatorSourceEntity(
                        indicatorId = indicatorId,
                        listId = USER_SECURITY_BLOCKLIST_ID,
                        firstSeenUtcMs = addedAtUtcMs,
                        lastSeenUtcMs = addedAtUtcMs,
                        confidence = 100,
                        expiresAtUtcMs = null,
                        tagsJson = "[\"security\",\"user_blocklist\"]",
                        reference = "Added by user in NetWatch security blocklist"
                    )
                )
            }
        }
    }

    override suspend fun removeUserBlockedDomain(indicatorId: Long) {
        database.withTransaction {
            val now = System.currentTimeMillis()
            netWatchDao.removeIndicatorFromList(indicatorId, USER_SECURITY_BLOCKLIST_ID)
            val remainingConfidence = netWatchDao.getMaxActiveSourceConfidence(indicatorId, now)
            if (remainingConfidence != null) {
                netWatchDao.updateIndicatorReputation(
                    id = indicatorId,
                    reputation = "MALICIOUS",
                    confidence = remainingConfidence,
                    seenAtUtcMs = now
                )
            } else {
                netWatchDao.updateIndicatorReputation(
                    id = indicatorId,
                    reputation = "UNKNOWN",
                    confidence = 0,
                    seenAtUtcMs = now
                )
            }
        }
    }

    override suspend fun getBlockedDomainsForPolicy(): Pair<Set<String>, Set<String>> {
        val now = System.currentTimeMillis()
        val malicious = netWatchDao.getActiveMaliciousDomainIndicators(now)
        val userIds = netWatchDao.getIndicatorIdsForList(USER_SECURITY_BLOCKLIST_ID).toSet()
        val userDomains = malicious.filter { it.id in userIds }.map { it.valueNorm }.toSet()
        val otherSecDomains = malicious.filter { it.id !in userIds }.map { it.valueNorm }.toSet()
        return userDomains to otherSecDomains
    }

    override suspend fun recordDnsPolicyEvaluation(
        id: String,
        decision: DnsPolicyDecision,
        qtype: Int,
        observedAtUtcMs: Long,
        modeLabel: String
    ) {
        database.withTransaction {
            netWatchDao.insertDnsObservation(
                DnsObservationEntity(
                    id = id,
                    observedAtUtcMs = observedAtUtcMs,
                    domainNorm = decision.normalizedDomain,
                    qtype = qtype,
                    action = decision.action.name,
                    matchedRule = decision.matchedRule,
                    modeLabel = modeLabel
                )
            )

            val prevStat = netWatchDao.findDomainStat(decision.normalizedDomain)
            netWatchDao.upsertDomainStat(
                DnsDomainStatEntity(
                    domainNorm = decision.normalizedDomain,
                    totalCount = (prevStat?.totalCount ?: 0) + 1,
                    blockedCount = (prevStat?.blockedCount ?: 0) + if (decision.isBlocked) 1 else 0,
                    firstSeenUtcMs = prevStat?.firstSeenUtcMs ?: observedAtUtcMs,
                    lastSeenUtcMs = observedAtUtcMs
                )
            )

            // Record DOMAIN indicator sighting for non-causal cross-module correlation
            val existing = indicatorDao.findByTypeAndValue(IndicatorType.DOMAIN.name, decision.normalizedDomain)
            val indicatorId = if (existing != null) {
                indicatorDao.touchLastSeen(existing.id, observedAtUtcMs)
                existing.id
            } else {
                indicatorDao.insertIndicator(
                    IndicatorEntity(
                        type = IndicatorType.DOMAIN.name,
                        valueNorm = decision.normalizedDomain,
                        firstSeenUtcMs = observedAtUtcMs,
                        lastSeenUtcMs = observedAtUtcMs
                    )
                )
            }
            if (indicatorId > 0L) {
                indicatorDao.insertOccurrence(
                    IndicatorOccurrenceEntity(
                        indicatorId = indicatorId,
                        subjectKind = "DNS_OBSERVATION",
                        subjectId = id,
                        context = decision.action.name,
                        byteOffset = null,
                        observedAtUtcMs = observedAtUtcMs
                    )
                )
            }

            if (decision.isBlocked) {
                val eventId = Ulid.generate(observedAtUtcMs + 1)
                eventDao.insertEvent(
                    SecurityEventEntity(
                        id = eventId,
                        type = "DNS_POLICY_BLOCK_TEST",
                        sourceModule = SourceModule.NETWORK.name,
                        occurredAtUtcMs = observedAtUtcMs,
                        lastOccurredAtUtcMs = observedAtUtcMs,
                        recordedAtUtcMs = observedAtUtcMs,
                        occurrenceCount = 1,
                        severity = Severity.MEDIUM.name,
                        confidence = Confidence.HIGH.name,
                        summary = "DNS policy matched blocked domain ${decision.normalizedDomain} (${decision.matchedRule})",
                        summaryParamsJson = "{}",
                        entityKind = "DNS_OBSERVATION",
                        entityRef = id,
                        provenanceJson = "{}",
                        mode = EventMode.MANUAL.name,
                        alertState = AlertState.NONE.name,
                        alertUpdatedAtUtcMs = null,
                        dedupeKey = null
                    )
                )
                eventDao.insertEventEvidence(
                    EventEvidenceEntity(
                        eventId = eventId,
                        refKind = "DNS_OBSERVATION",
                        refId = id,
                        role = "PRIMARY"
                    )
                )
            }
        }
    }

    override suspend fun recordMonitorSessionStart(
        sessionId: String,
        startedAtUtcMs: Long,
        mode: String
    ) {
        netWatchDao.insertSession(
            com.example.sentinel.data.local.db.entity.MonitorSessionEntity(
                id = sessionId,
                startedAtUtcMs = startedAtUtcMs,
                endedAtUtcMs = null,
                mode = mode,
                endReason = null
            )
        )
    }

    override suspend fun recordMonitorSessionEnd(
        sessionId: String,
        endedAtUtcMs: Long,
        endReason: String
    ) {
        netWatchDao.endSession(
            sessionId = sessionId,
            endedAtUtcMs = endedAtUtcMs,
            endReason = endReason
        )
    }

    override suspend fun recordLiveDnsObservation(
        id: String,
        sessionId: String,
        domainNorm: String,
        qtype: Int,
        action: DnsPolicyAction,
        matchedRule: String?,
        observedAtUtcMs: Long,
        attribution: String
    ) {
        val isBlocked = action != DnsPolicyAction.ALLOW
        val modeLabel = "Live DNS VPN ($attribution)"
        database.withTransaction {
            netWatchDao.insertDnsObservation(
                DnsObservationEntity(
                    id = id,
                    observedAtUtcMs = observedAtUtcMs,
                    domainNorm = domainNorm,
                    qtype = qtype,
                    action = action.name,
                    matchedRule = matchedRule,
                    modeLabel = modeLabel
                )
            )

            val prevStat = netWatchDao.findDomainStat(domainNorm)
            netWatchDao.upsertDomainStat(
                DnsDomainStatEntity(
                    domainNorm = domainNorm,
                    totalCount = (prevStat?.totalCount ?: 0) + 1,
                    blockedCount = (prevStat?.blockedCount ?: 0) + if (isBlocked) 1 else 0,
                    firstSeenUtcMs = prevStat?.firstSeenUtcMs ?: observedAtUtcMs,
                    lastSeenUtcMs = observedAtUtcMs
                )
            )

            // Upsert DOMAIN indicator sighting for non-causal cross-module correlation
            val existingIndicator = indicatorDao.findByTypeAndValue(IndicatorType.DOMAIN.name, domainNorm)
            val indicatorId = if (existingIndicator != null) {
                indicatorDao.touchLastSeen(existingIndicator.id, observedAtUtcMs)
                existingIndicator.id
            } else {
                indicatorDao.insertIndicator(
                    IndicatorEntity(
                        type = IndicatorType.DOMAIN.name,
                        valueNorm = domainNorm,
                        firstSeenUtcMs = observedAtUtcMs,
                        lastSeenUtcMs = observedAtUtcMs
                    )
                )
            }
            if (indicatorId > 0L) {
                indicatorDao.insertOccurrence(
                    IndicatorOccurrenceEntity(
                        indicatorId = indicatorId,
                        subjectKind = "DNS_OBSERVATION",
                        subjectId = id,
                        context = "${action.name}:$attribution",
                        byteOffset = null,
                        observedAtUtcMs = observedAtUtcMs
                    )
                )
            }

            // Emit a deduplicated SecurityEvent only on blocked live queries so retries don't spam alerts
            if (isBlocked) {
                val dedupeKey = "NETWATCH_LIVE_BLOCK:$sessionId:$domainNorm"
                val existingEvent = eventDao.findByDedupeKey(dedupeKey)
                if (existingEvent != null) {
                    eventDao.incrementOccurrence(existingEvent.id, observedAtUtcMs)
                } else {
                    val eventId = Ulid.generate(observedAtUtcMs + 1)
                    val safeRule = matchedRule ?: domainNorm
                    eventDao.insertEvent(
                        SecurityEventEntity(
                            id = eventId,
                            type = "DNS_POLICY_BLOCK_LIVE",
                            sourceModule = SourceModule.NETWORK.name,
                            occurredAtUtcMs = observedAtUtcMs,
                            lastOccurredAtUtcMs = observedAtUtcMs,
                            recordedAtUtcMs = observedAtUtcMs,
                            occurrenceCount = 1,
                            severity = Severity.HIGH.name,
                            confidence = Confidence.HIGH.name,
                            summary = "Blocked live DNS query for $domainNorm ($safeRule) · attribution: $attribution",
                            summaryParamsJson = "{}",
                            entityKind = "DNS_OBSERVATION",
                            entityRef = id,
                            provenanceJson = "{\"sessionId\":\"$sessionId\",\"attribution\":\"$attribution\"}",
                            mode = EventMode.LIVE.name,
                            alertState = AlertState.OPEN.name,
                            alertUpdatedAtUtcMs = observedAtUtcMs,
                            dedupeKey = dedupeKey
                        )
                    )
                    eventDao.insertEventEvidence(
                        EventEvidenceEntity(
                            eventId = eventId,
                            refKind = "DNS_OBSERVATION",
                            refId = id,
                            role = "PRIMARY"
                        )
                    )
                }
            }
        }
    }
}
