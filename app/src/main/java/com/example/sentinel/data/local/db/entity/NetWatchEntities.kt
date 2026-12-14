package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "monitor_sessions",
    indices = [Index(value = ["started_at_utc_ms"])]
)
data class MonitorSessionEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "started_at_utc_ms") val startedAtUtcMs: Long,
    @ColumnInfo(name = "ended_at_utc_ms") val endedAtUtcMs: Long?,
    @ColumnInfo(name = "mode") val mode: String,
    @ColumnInfo(name = "end_reason") val endReason: String?
)

@Entity(
    tableName = "network_transitions",
    indices = [Index(value = ["occurred_at_utc_ms"])]
)
data class NetworkTransitionEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    @ColumnInfo(name = "occurred_at_utc_ms") val occurredAtUtcMs: Long,
    @ColumnInfo(name = "primary_transport") val primaryTransport: String,
    @ColumnInfo(name = "is_connected") val isConnected: Boolean,
    @ColumnInfo(name = "is_metered") val isMetered: Boolean,
    @ColumnInfo(name = "has_active_other_vpn") val hasActiveOtherVpn: Boolean,
    @ColumnInfo(name = "private_dns_mode") val privateDnsMode: String,
    @ColumnInfo(name = "private_dns_server_name") val privateDnsServerName: String?,
    @ColumnInfo(name = "dns_servers_joined") val dnsServersJoined: String
)

@Entity(
    tableName = "dns_observations",
    indices = [
        Index(value = ["observed_at_utc_ms"]),
        Index(value = ["domain_norm", "observed_at_utc_ms"])
    ]
)
data class DnsObservationEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "observed_at_utc_ms") val observedAtUtcMs: Long,
    @ColumnInfo(name = "domain_norm") val domainNorm: String,
    @ColumnInfo(name = "qtype") val qtype: Int,
    @ColumnInfo(name = "action") val action: String,
    @ColumnInfo(name = "matched_rule") val matchedRule: String?,
    @ColumnInfo(name = "mode_label") val modeLabel: String
)

@Entity(
    tableName = "dns_domain_stats"
)
data class DnsDomainStatEntity(
    @PrimaryKey @ColumnInfo(name = "domain_norm") val domainNorm: String,
    @ColumnInfo(name = "total_count") val totalCount: Int,
    @ColumnInfo(name = "blocked_count") val blockedCount: Int,
    @ColumnInfo(name = "first_seen_utc_ms") val firstSeenUtcMs: Long,
    @ColumnInfo(name = "last_seen_utc_ms") val lastSeenUtcMs: Long
)
