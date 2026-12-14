package com.example.sentinel.domain.repository

import com.example.sentinel.engine.intel.CrossModuleCorrelation
import com.example.sentinel.engine.network.DnsDomainStatRecord
import com.example.sentinel.engine.network.DnsObservationRecord
import com.example.sentinel.engine.network.DnsPolicyDecision
import com.example.sentinel.engine.network.NetworkConnectivitySnapshot
import com.example.sentinel.engine.network.NetworkTransitionRecord
import com.example.sentinel.engine.network.SecurityBlockedDomain
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf

interface NetWatchRepository {
    fun observeSecurityBlocklist(): Flow<List<SecurityBlockedDomain>>
    fun observeRecentDnsObservations(limit: Int = 50): Flow<List<DnsObservationRecord>>
    fun observeTopDomainStats(limit: Int = 6): Flow<List<DnsDomainStatRecord>> = flowOf(emptyList())
    fun observeNetworkTransitions(limit: Int = 20): Flow<List<NetworkTransitionRecord>>
    fun observeCrossModuleCorrelations(): Flow<List<CrossModuleCorrelation>>

    suspend fun recordNetworkSnapshot(snapshot: NetworkConnectivitySnapshot)
    suspend fun addUserBlockedDomain(normalizedDomain: String, addedAtUtcMs: Long)
    suspend fun removeUserBlockedDomain(indicatorId: Long)
    suspend fun getBlockedDomainsForPolicy(): Pair<Set<String>, Set<String>>
    suspend fun recordDnsPolicyEvaluation(
        id: String,
        decision: DnsPolicyDecision,
        qtype: Int,
        observedAtUtcMs: Long,
        modeLabel: String
    )

    suspend fun recordMonitorSessionStart(
        sessionId: String,
        startedAtUtcMs: Long,
        mode: String = "LIVE_DNS_VPN"
    ) {}

    suspend fun recordMonitorSessionEnd(
        sessionId: String,
        endedAtUtcMs: Long,
        endReason: String
    ) {}

    suspend fun recordLiveDnsObservation(
        id: String,
        sessionId: String,
        domainNorm: String,
        qtype: Int,
        action: com.example.sentinel.engine.network.DnsPolicyAction,
        matchedRule: String?,
        observedAtUtcMs: Long,
        attribution: String = "SYSTEM_RESOLVER"
    ) {}
}
