package com.example.sentinel.platform.vpn

import com.example.sentinel.domain.platform.NetWatchVpnSessionStatus
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/**
 * Process-local state holder bridging [SentinelDnsVpnService] and [AndroidNetWatchVpnController].
 */
internal object NetWatchVpnStateBus {
    private val _status = MutableStateFlow(NetWatchVpnSessionStatus())
    val status: StateFlow<NetWatchVpnSessionStatus> = _status.asStateFlow()

    fun update(transform: (NetWatchVpnSessionStatus) -> NetWatchVpnSessionStatus) {
        _status.update(transform)
    }

    fun set(newStatus: NetWatchVpnSessionStatus) {
        _status.value = newStatus
    }
}
