package com.example.sentinel.feature.netwatch

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.NetWatchVpnController
import com.example.sentinel.domain.platform.NetWatchVpnSessionStatus
import com.example.sentinel.domain.platform.NoOpNetWatchVpnController
import com.example.sentinel.domain.repository.NetWatchRepository
import com.example.sentinel.domain.usecase.AddSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.EvaluateDnsPolicyUseCase
import com.example.sentinel.domain.usecase.RefreshNetworkOverviewUseCase
import com.example.sentinel.domain.usecase.RemoveSecurityBlockedDomainUseCase
import com.example.sentinel.engine.intel.CrossModuleCorrelation
import com.example.sentinel.engine.network.DnsDomainStatRecord
import com.example.sentinel.engine.network.DnsObservationRecord
import com.example.sentinel.engine.network.DnsPolicyDecision
import com.example.sentinel.engine.network.NetworkConnectivitySnapshot
import com.example.sentinel.engine.network.NetworkTransitionRecord
import com.example.sentinel.engine.network.SecurityBlockedDomain
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class NetWatchUiState(
    val snapshot: NetworkConnectivitySnapshot? = null,
    val vpnStatus: NetWatchVpnSessionStatus = NetWatchVpnSessionStatus(),
    val blockedDomains: List<SecurityBlockedDomain> = emptyList(),
    val recentObservations: List<DnsObservationRecord> = emptyList(),
    val topDomainStats: List<DnsDomainStatRecord> = emptyList(),
    val transitions: List<NetworkTransitionRecord> = emptyList(),
    val correlations: List<CrossModuleCorrelation> = emptyList(),
    val blocklistInput: String = "",
    val policyTestInput: String = "",
    val lastPolicyDecision: DnsPolicyDecision? = null,
    val isRefreshing: Boolean = false,
    val isEvaluatingPolicy: Boolean = false,
    val errorMessage: String? = null,
    val statusBanner: String? = null
)

class NetWatchViewModel(
    private val refreshNetworkOverview: RefreshNetworkOverviewUseCase,
    private val addSecurityBlockedDomain: AddSecurityBlockedDomainUseCase,
    private val removeSecurityBlockedDomain: RemoveSecurityBlockedDomainUseCase,
    private val evaluateDnsPolicy: EvaluateDnsPolicyUseCase,
    repository: NetWatchRepository,
    private val vpnController: NetWatchVpnController = NoOpNetWatchVpnController
) : ViewModel() {

    private val localState = MutableStateFlow(LocalState())

    private val dnsDataFlow = combine(
        repository.observeRecentDnsObservations(limit = 50).onStart { emit(emptyList()) },
        repository.observeTopDomainStats(limit = 6).onStart { emit(emptyList()) }
    ) { observations, topStats -> observations to topStats }

    private val networkMetaFlow = combine(
        repository.observeNetworkTransitions(limit = 10).onStart { emit(emptyList()) },
        repository.observeCrossModuleCorrelations().onStart { emit(emptyList()) },
        vpnController.status
    ) { transitions, correlations, vpnStatus -> Triple(transitions, correlations, vpnStatus) }

    val uiState: StateFlow<NetWatchUiState> = combine(
        repository.observeSecurityBlocklist().onStart { emit(emptyList()) },
        dnsDataFlow,
        networkMetaFlow,
        localState
    ) { blocked, (observations, topStats), (transitions, correlations, vpnStatus), local ->
        NetWatchUiState(
            snapshot = local.snapshot,
            vpnStatus = vpnStatus,
            blockedDomains = blocked,
            recentObservations = observations,
            topDomainStats = topStats,
            transitions = transitions,
            correlations = correlations,
            blocklistInput = local.blocklistInput,
            policyTestInput = local.policyTestInput,
            lastPolicyDecision = local.lastPolicyDecision,
            isRefreshing = local.isRefreshing,
            isEvaluatingPolicy = local.isEvaluatingPolicy,
            errorMessage = local.errorMessage,
            statusBanner = local.statusBanner
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = NetWatchUiState()
    )

    init {
        refreshNetwork()
    }

    fun refreshNetwork() {
        if (localState.value.isRefreshing) return
        localState.update { it.copy(isRefreshing = true, errorMessage = null) }
        viewModelScope.launch {
            when (val outcome = refreshNetworkOverview()) {
                is Outcome.Success -> {
                    localState.update {
                        it.copy(
                            snapshot = outcome.value,
                            isRefreshing = false
                        )
                    }
                }
                is Outcome.Failure -> {
                    localState.update {
                        it.copy(
                            isRefreshing = false,
                            errorMessage = outcome.error.userMessage
                        )
                    }
                }
            }
        }
    }

    fun onVpnConsentResult(granted: Boolean) {
        vpnController.onPermissionResult(granted)
        if (!granted) {
            localState.update {
                it.copy(statusBanner = "Android VPN permission was declined. Offline DNS policy checks remain available.")
            }
        } else {
            localState.update {
                it.copy(errorMessage = null, statusBanner = "Starting local DNS-only VPN monitor…")
            }
        }
    }

    fun startLiveVpnMonitoring() {
        localState.update { it.copy(errorMessage = null) }
        vpnController.startMonitoring()
    }

    fun stopLiveVpnMonitoring() {
        vpnController.stopMonitoring()
        localState.update {
            it.copy(statusBanner = "Stopped local DNS VPN monitoring.")
        }
    }

    fun onBlocklistInputChange(value: String) {
        localState.update { it.copy(blocklistInput = value, errorMessage = null) }
    }

    fun onPolicyTestInputChange(value: String) {
        localState.update { it.copy(policyTestInput = value, errorMessage = null) }
    }

    fun addBlockedDomain() {
        val raw = localState.value.blocklistInput.trim()
        if (raw.isEmpty()) {
            localState.update { it.copy(errorMessage = "Enter a domain name to add to your security blocklist.") }
            return
        }
        viewModelScope.launch {
            when (val outcome = addSecurityBlockedDomain(raw)) {
                is Outcome.Success -> {
                    localState.update {
                        it.copy(
                            blocklistInput = "",
                            errorMessage = null,
                            statusBanner = "Added '${outcome.value}' to your local security blocklist (used by Link Checking and NetWatch)."
                        )
                    }
                }
                is Outcome.Failure -> {
                    localState.update { it.copy(errorMessage = outcome.error.userMessage) }
                }
            }
        }
    }

    fun removeBlockedDomain(indicatorId: Long) {
        viewModelScope.launch {
            removeSecurityBlockedDomain(indicatorId)
            localState.update { it.copy(statusBanner = "Removed domain from your security blocklist.") }
        }
    }

    fun testDnsPolicy() {
        val raw = localState.value.policyTestInput.trim()
        if (raw.isEmpty()) {
            localState.update { it.copy(errorMessage = "Enter a domain name to test against your DNS policy.") }
            return
        }
        if (localState.value.isEvaluatingPolicy) return
        localState.update { it.copy(isEvaluatingPolicy = true, errorMessage = null, statusBanner = null) }
        viewModelScope.launch {
            when (val outcome = evaluateDnsPolicy(raw)) {
                is Outcome.Success -> {
                    localState.update {
                        it.copy(
                            lastPolicyDecision = outcome.value,
                            isEvaluatingPolicy = false,
                            statusBanner = "Evaluated '${outcome.value.normalizedDomain}' offline against your security policy."
                        )
                    }
                }
                is Outcome.Failure -> {
                    localState.update {
                        it.copy(
                            isEvaluatingPolicy = false,
                            errorMessage = outcome.error.userMessage
                        )
                    }
                }
            }
        }
    }

    private data class LocalState(
        val snapshot: NetworkConnectivitySnapshot? = null,
        val blocklistInput: String = "",
        val policyTestInput: String = "",
        val lastPolicyDecision: DnsPolicyDecision? = null,
        val isRefreshing: Boolean = false,
        val isEvaluatingPolicy: Boolean = false,
        val errorMessage: String? = null,
        val statusBanner: String? = null
    )

    companion object {
        fun factory(
            refreshNetworkOverview: RefreshNetworkOverviewUseCase,
            addSecurityBlockedDomain: AddSecurityBlockedDomainUseCase,
            removeSecurityBlockedDomain: RemoveSecurityBlockedDomainUseCase,
            evaluateDnsPolicy: EvaluateDnsPolicyUseCase,
            repository: NetWatchRepository,
            vpnController: NetWatchVpnController = NoOpNetWatchVpnController
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                NetWatchViewModel(
                    refreshNetworkOverview = refreshNetworkOverview,
                    addSecurityBlockedDomain = addSecurityBlockedDomain,
                    removeSecurityBlockedDomain = removeSecurityBlockedDomain,
                    evaluateDnsPolicy = evaluateDnsPolicy,
                    repository = repository,
                    vpnController = vpnController
                ) as T
        }
    }
}
