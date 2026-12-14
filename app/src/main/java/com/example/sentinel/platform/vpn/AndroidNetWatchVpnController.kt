package com.example.sentinel.platform.vpn

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.example.sentinel.domain.platform.ConnectivityInspector
import com.example.sentinel.domain.platform.NetWatchVpnController
import com.example.sentinel.domain.platform.NetWatchVpnSessionStatus
import com.example.sentinel.domain.platform.NetWatchVpnState
import kotlinx.coroutines.flow.StateFlow

/**
 * Android platform implementation of [NetWatchVpnController].
 * Confines android.net.VpnService.prepare() and service lifecycle strictly inside platform/vpn/.
 */
class AndroidNetWatchVpnController(
    private val context: Context,
    private val connectivityInspector: ConnectivityInspector
) : NetWatchVpnController {

    override val status: StateFlow<NetWatchVpnSessionStatus> = NetWatchVpnStateBus.status

    override fun isVpnPermissionGranted(): Boolean =
        runCatching { VpnService.prepare(context) == null }.getOrDefault(false)

    override fun startMonitoring() {
        val current = status.value
        if (current.isActive) return

        // Detect an existing active third-party VPN before asking Android to replace it
        val snapshot = runCatching { connectivityInspector.inspectCurrentNetwork() }.getOrNull()
        if (snapshot != null && snapshot.hasActiveOtherVpn) {
            NetWatchVpnStateBus.set(
                current.copy(
                    state = NetWatchVpnState.CONFLICT_EXISTING_VPN,
                    errorMessage = "Another VPN is currently active. Android allows only one active VpnService at a time; disconnect the other VPN first or keep using offline DNS policy checks."
                )
            )
            return
        }

        if (!isVpnPermissionGranted()) {
            NetWatchVpnStateBus.set(
                current.copy(
                    state = NetWatchVpnState.PERMISSION_REQUIRED,
                    errorMessage = "Approve the Android VPN consent dialog to start local DNS monitoring."
                )
            )
            return
        }

        val intent = Intent(context, SentinelDnsVpnService::class.java).apply {
            action = SentinelDnsVpnService.ACTION_START
        }
        try {
            ContextCompat.startForegroundService(context, intent)
        } catch (t: Throwable) {
            NetWatchVpnStateBus.set(
                current.copy(
                    state = NetWatchVpnState.ERROR,
                    errorMessage = "Could not launch NetWatch VPN service: ${t::class.simpleName}."
                )
            )
        }
    }

    override fun stopMonitoring() {
        val intent = Intent(context, SentinelDnsVpnService::class.java).apply {
            action = SentinelDnsVpnService.ACTION_STOP
        }
        runCatching { context.startService(intent) }
        if (status.value.state != NetWatchVpnState.STOPPED) {
            NetWatchVpnStateBus.update {
                it.copy(
                    state = NetWatchVpnState.STOPPED,
                    errorMessage = null
                )
            }
        }
    }

    override fun onPermissionResult(granted: Boolean) {
        if (granted) {
            startMonitoring()
        } else {
            NetWatchVpnStateBus.update {
                it.copy(
                    state = NetWatchVpnState.PERMISSION_REQUIRED,
                    errorMessage = "Android VPN permission was declined. Live DNS monitoring remains inactive."
                )
            }
        }
    }

    companion object {
        /**
         * Returns the system VPN consent Intent if permission is not yet granted, or null if ready.
         * Keeps android.net.VpnService confined inside platform/vpn/.
         */
        fun prepareConsentIntent(context: Context): Intent? =
            runCatching { VpnService.prepare(context) }.getOrNull()
    }
}
