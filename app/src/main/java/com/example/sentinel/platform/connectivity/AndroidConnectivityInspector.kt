package com.example.sentinel.platform.connectivity

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.example.sentinel.domain.platform.ConnectivityInspector
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.network.NetworkConnectivitySnapshot
import com.example.sentinel.engine.network.NetworkTransportType
import com.example.sentinel.engine.network.PrivateDnsMode

/**
 * Reads genuine active network, transport, metered state, DNS servers, Private DNS
 * status, and existing VPN conflict state from Android's ConnectivityManager.
 *
 * Never invents traffic or claims live VPN DNS interception is running.
 */
class AndroidConnectivityInspector(
    private val context: Context,
    private val clock: SentinelClock
) : ConnectivityInspector {

    override fun inspectCurrentNetwork(): NetworkConnectivitySnapshot {
        val now = clock.nowUtcMs()
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return offlineSnapshot(now)

        val activeNetwork = try {
            cm.activeNetwork
        } catch (_: SecurityException) {
            return offlineSnapshot(now)
        } ?: return offlineSnapshot(now)

        val caps = try {
            cm.getNetworkCapabilities(activeNetwork)
        } catch (_: SecurityException) {
            null
        }
        val linkProps = try {
            cm.getLinkProperties(activeNetwork)
        } catch (_: SecurityException) {
            null
        }

        val transports = buildList {
            if (caps != null) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add(NetworkTransportType.WIFI)
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add(NetworkTransportType.CELLULAR)
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add(NetworkTransportType.ETHERNET)
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add(NetworkTransportType.VPN)
                if (isEmpty()) add(NetworkTransportType.OTHER)
            }
        }

        val hasVpnTransport = transports.contains(NetworkTransportType.VPN) ||
            hasAnyVpnNetwork(cm)

        val primary = when {
            transports.contains(NetworkTransportType.WIFI) -> NetworkTransportType.WIFI
            transports.contains(NetworkTransportType.ETHERNET) -> NetworkTransportType.ETHERNET
            transports.contains(NetworkTransportType.CELLULAR) -> NetworkTransportType.CELLULAR
            transports.contains(NetworkTransportType.VPN) -> NetworkTransportType.VPN
            transports.isNotEmpty() -> transports.first()
            else -> NetworkTransportType.NONE
        }

        val isConnected = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true ||
            transports.isNotEmpty()
        val isValidated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val isMetered = caps?.let { !it.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) }
            ?: try {
                cm.isActiveNetworkMetered
            } catch (_: SecurityException) {
                false
            }

        val dnsServers = linkProps?.dnsServers
            ?.mapNotNull { it.hostAddress }
            ?.distinct()
            .orEmpty()

        val (privateDnsMode, privateDnsName) = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && linkProps != null) {
            val active = linkProps.isPrivateDnsActive
            val serverName = linkProps.privateDnsServerName?.takeIf { it.isNotBlank() }
            when {
                active && serverName != null -> PrivateDnsMode.STRICT_DOT to serverName
                active -> PrivateDnsMode.OPPORTUNISTIC to null
                else -> PrivateDnsMode.OFF to null
            }
        } else {
            PrivateDnsMode.UNKNOWN to null
        }

        return NetworkConnectivitySnapshot(
            isConnected = isConnected,
            isValidated = isValidated,
            isMetered = isMetered,
            transports = transports,
            primaryTransport = primary,
            hasActiveOtherVpn = hasVpnTransport,
            dnsServers = dnsServers,
            privateDnsMode = privateDnsMode,
            privateDnsServerName = privateDnsName,
            interfaceName = linkProps?.interfaceName,
            observedAtUtcMs = now
        )
    }

    private fun hasAnyVpnNetwork(cm: ConnectivityManager): Boolean {
        return try {
            @Suppress("DEPRECATION")
            cm.allNetworks.any { net ->
                cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            }
        } catch (_: SecurityException) {
            false
        }
    }

    private fun offlineSnapshot(now: Long): NetworkConnectivitySnapshot = NetworkConnectivitySnapshot(
        isConnected = false,
        isValidated = false,
        isMetered = false,
        transports = emptyList(),
        primaryTransport = NetworkTransportType.NONE,
        hasActiveOtherVpn = false,
        dnsServers = emptyList(),
        privateDnsMode = PrivateDnsMode.UNKNOWN,
        privateDnsServerName = null,
        interfaceName = null,
        observedAtUtcMs = now
    )
}
