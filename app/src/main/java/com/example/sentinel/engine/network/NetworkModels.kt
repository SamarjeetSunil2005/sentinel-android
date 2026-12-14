package com.example.sentinel.engine.network

enum class NetworkTransportType(val displayName: String) {
    WIFI("Wi-Fi"),
    CELLULAR("Mobile data"),
    ETHERNET("Ethernet"),
    VPN("VPN"),
    OTHER("Other network"),
    NONE("Offline")
}

enum class PrivateDnsMode(val displayName: String) {
    OFF("Off"),
    OPPORTUNISTIC("Automatic (opportunistic)"),
    STRICT_DOT("Strict Private DNS (DoT)"),
    UNKNOWN("Unknown")
}

data class NetworkConnectivitySnapshot(
    val isConnected: Boolean,
    val isValidated: Boolean,
    val isMetered: Boolean,
    val transports: List<NetworkTransportType>,
    val primaryTransport: NetworkTransportType,
    val hasActiveOtherVpn: Boolean,
    val dnsServers: List<String>,
    val privateDnsMode: PrivateDnsMode,
    val privateDnsServerName: String?,
    val interfaceName: String?,
    val observedAtUtcMs: Long
)

data class DnsPacketInfo(
    val ipVersion: Int,
    val transactionId: Int,
    val isResponse: Boolean,
    val qname: String,
    val qtype: Int,
    val rcode: Int,
    val questionEndOffset: Int
)

enum class DnsPolicyAction(val displayName: String) {
    ALLOW("Allowed"),
    BLOCK_USER_LIST("Blocked (your security list)"),
    BLOCK_SECURITY_LIST("Blocked (local security indicator)")
}

data class DnsPolicyDecision(
    val normalizedDomain: String,
    val action: DnsPolicyAction,
    val matchedRule: String?,
    val reason: String,
    val syntheticNxdomainBytes: ByteArray? = null
) {
    val isBlocked: Boolean
        get() = action != DnsPolicyAction.ALLOW
}

data class SecurityBlockedDomain(
    val indicatorId: Long,
    val domain: String,
    val sourceLabel: String,
    val addedAtUtcMs: Long
)

data class DnsObservationRecord(
    val id: String,
    val observedAtUtcMs: Long,
    val domain: String,
    val qtype: Int,
    val action: DnsPolicyAction,
    val matchedRule: String?,
    val modeLabel: String
)

data class NetworkTransitionRecord(
    val id: Long,
    val occurredAtUtcMs: Long,
    val primaryTransport: NetworkTransportType,
    val isMetered: Boolean,
    val hasActiveOtherVpn: Boolean,
    val privateDnsMode: PrivateDnsMode,
    val dnsServerCount: Int
)

data class DnsDomainStatRecord(
    val domain: String,
    val totalCount: Int,
    val blockedCount: Int,
    val lastSeenUtcMs: Long
)
