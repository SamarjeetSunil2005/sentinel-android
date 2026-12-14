package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.ConnectivityInspector
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.NetWatchRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.network.DnsPacketParser
import com.example.sentinel.engine.network.DnsPolicyDecision
import com.example.sentinel.engine.network.DnsPolicyEngine
import com.example.sentinel.engine.network.NetworkConnectivitySnapshot
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext

class RefreshNetworkOverviewUseCase(
    private val connectivityInspector: ConnectivityInspector,
    private val repository: NetWatchRepository,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    suspend operator fun invoke(): Outcome<NetworkConnectivitySnapshot> = withContext(dispatchers.io) {
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.NETWATCH_OVERVIEW,
            sourceModule = SourceModule.NETWORK,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "NETWORK_OVERVIEW",
            summaryCode = "NETWATCH_OVERVIEW_STARTED",
            summaryText = "Network overview inspection started."
        )
        try {
            val inspectStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "CONNECTIVITY_INSPECTION",
                stageLabel = "Inspect active transport & Private DNS"
            )
            val snapshot = connectivityInspector.inspectCurrentNetwork()
            operationRecorder.completeStep(
                step = inspectStep,
                details = mapOf(
                    "transport" to snapshot.primaryTransport.name,
                    "privateDnsMode" to snapshot.privateDnsMode.name,
                    "otherVpnActive" to snapshot.hasActiveOtherVpn,
                    "dnsServerCount" to snapshot.dnsServers.size
                )
            )
            operationRecorder.skipStep(
                handle = opHandle,
                stageCode = "LIVE_VPN_MONITORING",
                stageLabel = "Live local VPN DNS capture",
                reasonCode = "REQUIRES_PHYSICAL_DEVICE_POC_0_3"
            )

            val saveStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "ROOM_PERSISTENCE",
                stageLabel = "Save network status snapshot"
            )
            repository.recordNetworkSnapshot(snapshot)
            operationRecorder.completeStep(saveStep, itemsEmitted = 1)

            operationRecorder.completeOperation(
                handle = opHandle,
                summaryCode = "NETWATCH_OVERVIEW_COMPLETE",
                summaryText = "Network overview refreshed (${snapshot.primaryTransport.name}, Private DNS: ${snapshot.privateDnsMode.name}).",
                checksRunCount = 1,
                checksSkippedCount = 1
            )
            Outcome.Success(snapshot)
        } catch (ce: CancellationException) {
            operationRecorder.cancelOperation(opHandle, "NETWATCH_OVERVIEW_CANCELLED", "Network refresh cancelled.")
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.NETWATCH_OVERVIEW_FAILED,
                summaryText = "Network overview inspection failed.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Unable to read active network details: ${DiagnosticRedactor.sanitizeText(t.message ?: t::class.simpleName ?: "error")}")
            )
        }
    }
}

class AddSecurityBlockedDomainUseCase(
    private val repository: NetWatchRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val auditLogRepository: AuditLogRepository? = null
) {
    suspend operator fun invoke(rawDomain: String): Outcome<String> = withContext(dispatchers.io) {
        val normalized = DnsPacketParser.normalizeDomain(rawDomain)
            ?: return@withContext Outcome.Failure(
                DomainError.UnreadableSource("Enter a valid domain name such as bad-domain.example.")
            )
        try {
            repository.addUserBlockedDomain(normalized, clock.nowUtcMs())
            runCatching {
                auditLogRepository?.append(
                    actor = "USER",
                    action = "DNS_BLOCKLIST_ADDED",
                    targetKind = "DOMAIN",
                    targetId = normalized
                )
            }
            Outcome.Success(normalized)
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            Outcome.Failure(DomainError.Unexpected("Could not save blocked domain: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}"))
        }
    }
}

class RemoveSecurityBlockedDomainUseCase(
    private val repository: NetWatchRepository,
    private val dispatchers: DispatcherProvider,
    private val auditLogRepository: AuditLogRepository? = null
) {
    suspend operator fun invoke(indicatorId: Long) = withContext(dispatchers.io) {
        repository.removeUserBlockedDomain(indicatorId)
        runCatching {
            auditLogRepository?.append(
                actor = "USER",
                action = "DNS_BLOCKLIST_REMOVED",
                targetKind = "INDICATOR",
                targetId = indicatorId.toString()
            )
        }
    }
}

class EvaluateDnsPolicyUseCase(
    private val repository: NetWatchRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    suspend operator fun invoke(rawDomain: String): Outcome<DnsPolicyDecision> = withContext(dispatchers.io) {
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.NETWATCH_POLICY,
            sourceModule = SourceModule.NETWORK,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "DNS_POLICY",
            summaryCode = "DNS_POLICY_STARTED",
            summaryText = "Offline DNS policy check started."
        )
        val normalized = DnsPacketParser.normalizeDomain(rawDomain)
        if (normalized == null) {
            val step = operationRecorder.startStep(opHandle, "DOMAIN_NORMALIZATION", "Normalize domain")
            operationRecorder.failStep(step, DiagnosticErrorCatalog.URL_INVALID_INPUT)
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.URL_INVALID_INPUT,
                summaryText = "Invalid domain name entered for DNS policy check."
            )
            return@withContext Outcome.Failure(
                DomainError.UnreadableSource("Enter a valid domain name to test against your security policy.")
            )
        }
        try {
            val loadStep = operationRecorder.startStep(opHandle, "LOAD_BLOCKLIST", "Load local security blocklist")
            val (userBlocked, secIndicators) = repository.getBlockedDomainsForPolicy()
            operationRecorder.completeStep(
                step = loadStep,
                itemsProcessed = userBlocked.size + secIndicators.size
            )

            val evalStep = operationRecorder.startStep(opHandle, "POLICY_EVALUATION", "Evaluate DNS policy")
            val decision = DnsPolicyEngine.evaluateDomain(
                rawDomain = normalized,
                userBlockedDomains = userBlocked,
                securityIndicatorDomains = secIndicators
            ) ?: run {
                operationRecorder.failStep(evalStep, DiagnosticErrorCatalog.URL_INVALID_INPUT)
                operationRecorder.failOperation(
                    handle = opHandle,
                    errorCode = DiagnosticErrorCatalog.URL_INVALID_INPUT,
                    summaryText = "Domain could not be evaluated."
                )
                return@withContext Outcome.Failure(
                    DomainError.UnreadableSource("Could not parse domain.")
                )
            }
            operationRecorder.completeStep(
                step = evalStep,
                details = mapOf("action" to decision.action.name)
            )

            val now = clock.nowUtcMs()
            val evalId = Ulid.generate(now)
            val saveStep = operationRecorder.startStep(opHandle, "ROOM_PERSISTENCE", "Record DNS policy evaluation")
            repository.recordDnsPolicyEvaluation(
                id = evalId,
                decision = decision,
                qtype = 1,
                observedAtUtcMs = now,
                modeLabel = "Offline policy check"
            )
            operationRecorder.completeStep(saveStep, itemsEmitted = 1)

            operationRecorder.completeOperation(
                handle = opHandle,
                summaryCode = "DNS_POLICY_COMPLETE",
                summaryText = "Offline DNS policy evaluated (${decision.action.name}).",
                checksRunCount = 1,
                resultRefKind = "DNS_QUERY_LOG",
                resultRefId = evalId
            )
            Outcome.Success(decision)
        } catch (ce: CancellationException) {
            operationRecorder.cancelOperation(opHandle, "DNS_POLICY_CANCELLED", "DNS policy check cancelled.")
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.UNEXPECTED_ERROR,
                summaryText = "DNS policy check failed.",
                throwable = t
            )
            Outcome.Failure(DomainError.Unexpected("DNS policy check failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}"))
        }
    }
}
