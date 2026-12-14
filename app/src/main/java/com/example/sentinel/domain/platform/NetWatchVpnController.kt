package com.example.sentinel.domain.platform

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

enum class NetWatchVpnState {
    IDLE,
    PERMISSION_REQUIRED,
    STARTING,
    RUNNING,
    STOPPED,
    REVOKED,
    CONFLICT_EXISTING_VPN,
    ERROR
}

data class NetWatchVpnSessionStatus(
    val state: NetWatchVpnState = NetWatchVpnState.IDLE,
    val sessionId: String? = null,
    val activeSinceUtcMs: Long? = null,
    val queriesObserved: Int = 0,
    val queriesBlocked: Int = 0,
    val upstreamFailures: Int = 0,
    val tcpDnsUnsupportedCount: Int = 0,
    val lastQueriedDomain: String? = null,
    val activeUpstreamDns: List<String> = emptyList(),
    val coverageWarning: String? = null,
    val errorMessage: String? = null
) {
    val isActive: Boolean
        get() = state == NetWatchVpnState.RUNNING || state == NetWatchVpnState.STARTING
}

/**
 * Domain boundary for NetWatch's live local DNS VPN controller.
 * Keeps platform VPN service APIs strictly isolated inside platform/vpn/.
 */
interface NetWatchVpnController {
    val status: StateFlow<NetWatchVpnSessionStatus>
    fun isVpnPermissionGranted(): Boolean
    fun startMonitoring()
    fun stopMonitoring()
    fun onPermissionResult(granted: Boolean)
}

object NoOpNetWatchVpnController : NetWatchVpnController {
    private val _status = MutableStateFlow(NetWatchVpnSessionStatus())
    override val status: StateFlow<NetWatchVpnSessionStatus> = _status
    override fun isVpnPermissionGranted(): Boolean = false
    override fun startMonitoring() {}
    override fun stopMonitoring() {}
    override fun onPermissionResult(granted: Boolean) {}
}
