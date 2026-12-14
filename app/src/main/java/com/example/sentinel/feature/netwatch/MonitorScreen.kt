package com.example.sentinel.feature.netwatch

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.sentinel.core.designsystem.AdaptiveCardHeader
import com.example.sentinel.core.designsystem.CheckCoverageRow
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyCapabilityPill
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.engine.device.DeviceAuditSummary
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.SourceModule

@Composable
fun MonitorScreen(
    capabilities: List<CapabilityStatus> = emptyList(),
    latestDeviceAudit: DeviceAuditSummary? = null,
    onOpenDeviceAudit: () -> Unit = {},
    onOpenNetwork: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    var coverageExpanded by remember { mutableStateOf(false) }
    val layout = LocalSentinelLayout.current

    val deviceAuditState = remember(capabilities) {
        capabilities.firstOrNull { it.id == "device_security_audit" }?.state
            ?: CapabilityState.UNAVAILABLE
    }
    val networkState = remember(capabilities) {
        capabilities.firstOrNull { it.id == "netwatch_dns_vpn" }?.state
            ?: CapabilityState.UNAVAILABLE
    }

    // Only genuine observable device checks are surfaced in the primary view.
    // Unobservable platform restrictions (USB debugging, storage encryption) live inside
    // "What can SENTINEL check?" so they are never misread as security failures.
    val observableDeviceChecks = remember(capabilities) {
        capabilities.filter { cap ->
            cap.module == SourceModule.DEVICE &&
                cap.id != "device_security_audit" &&
                cap.state == CapabilityState.AVAILABLE
        }
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("monitor_screen"),
        contentPadding = layout.screenPadding,
        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
    ) {
        // Header
        item {
            PageHeader(
                title = stringResource(R.string.protect_title),
                subtitle = stringResource(R.string.protect_subtitle)
            )
        }

        if (layout.useTwoColumnContent) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                    ) {
                        DeviceSecurityCard(
                            deviceAuditState = deviceAuditState,
                            latestDeviceAudit = latestDeviceAudit,
                            onOpenDeviceAudit = onOpenDeviceAudit
                        )
                        if (observableDeviceChecks.isNotEmpty()) {
                            DeviceBasicsSection(observableDeviceChecks = observableDeviceChecks)
                        }
                    }
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                    ) {
                        NetworkProtectionCard(
                            networkState = networkState,
                            onOpenNetwork = onOpenNetwork
                        )
                        UnderstandingProtectionSection(
                            coverageExpanded = coverageExpanded,
                            onToggle = { coverageExpanded = !coverageExpanded }
                        )
                    }
                }
            }
        } else {
            // Section 1 — Device security
            item {
                DeviceSecurityCard(
                    deviceAuditState = deviceAuditState,
                    latestDeviceAudit = latestDeviceAudit,
                    onOpenDeviceAudit = onOpenDeviceAudit
                )
            }

            // Genuine partial on-device checks (observable today on Android)
            if (observableDeviceChecks.isNotEmpty()) {
                item {
                    DeviceBasicsSection(observableDeviceChecks = observableDeviceChecks)
                }
            }

            // Section 2 — Network protection
            item {
                NetworkProtectionCard(
                    networkState = networkState,
                    onOpenNetwork = onOpenNetwork
                )
            }

            // Section 3 — Understanding your protection (Collapsible Advanced & Android Limits)
            item {
                UnderstandingProtectionSection(
                    coverageExpanded = coverageExpanded,
                    onToggle = { coverageExpanded = !coverageExpanded }
                )
            }
        }
    }
}

@Composable
private fun DeviceSecurityCard(
    deviceAuditState: CapabilityState,
    latestDeviceAudit: DeviceAuditSummary?,
    onOpenDeviceAudit: () -> Unit
) {
    SentinelCard {
        AdaptiveCardHeader(
            icon = Icons.Filled.PhoneAndroid,
            title = stringResource(R.string.protect_device_title),
            iconContainerColor = MaterialTheme.colorScheme.surfaceVariant,
            iconTint = MaterialTheme.colorScheme.primary,
            trailingBadge = { FriendlyCapabilityPill(state = deviceAuditState) }
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = stringResource(R.string.protect_device_desc),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (deviceAuditState == CapabilityState.AVAILABLE) {
            if (latestDeviceAudit != null) {
                Spacer(modifier = Modifier.height(10.dp))
                KeyValueLine("Last checked", SentinelCopy.friendlyDate(latestDeviceAudit.completedAtUtcMs))
                KeyValueLine("Apps reviewed", "${latestDeviceAudit.appsReviewedCount}")
                KeyValueLine("Items to review", "${latestDeviceAudit.attentionFindingCount}")
            }
            Spacer(modifier = Modifier.height(12.dp))
            Button(
                onClick = onOpenDeviceAudit,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("protect_open_device_audit")
            ) {
                Text(stringResource(R.string.home_action_review_device))
            }
        } else {
            Spacer(modifier = Modifier.height(10.dp))
            InformationalNotice(
                text = stringResource(R.string.protect_device_coming_later)
            )
        }
    }
}

@Composable
private fun DeviceBasicsSection(observableDeviceChecks: List<CapabilityStatus>) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.protect_device_basics_title))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            observableDeviceChecks.forEachIndexed { idx, cap ->
                ObservableDeviceCheckRow(capability = cap)
                if (idx < observableDeviceChecks.lastIndex) {
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 12.dp),
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun NetworkProtectionCard(
    networkState: CapabilityState,
    onOpenNetwork: () -> Unit
) {
    SentinelCard {
        AdaptiveCardHeader(
            icon = Icons.Filled.Language,
            title = stringResource(R.string.protect_network_title),
            iconContainerColor = MaterialTheme.colorScheme.surfaceVariant,
            iconTint = MaterialTheme.colorScheme.primary,
            trailingBadge = { FriendlyCapabilityPill(state = networkState) }
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = stringResource(R.string.protect_network_desc),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (networkState == CapabilityState.CONDITIONAL || networkState == CapabilityState.AVAILABLE) {
            Spacer(modifier = Modifier.height(10.dp))
            InformationalNotice(
                text = "Network overview, security-only DNS blocklist, and cross-module correlations are active. Live VpnService DNS filtering requires physical-device testing (PoC-0.3)."
            )
            Spacer(modifier = Modifier.height(12.dp))
            Button(
                onClick = onOpenNetwork,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("protect_open_network")
            ) {
                Text("Inspect network & DNS policy")
            }
        } else {
            Spacer(modifier = Modifier.height(10.dp))
            InformationalNotice(
                text = "${stringResource(R.string.protect_network_unavailable_title)} ${
                    stringResource(R.string.protect_network_unavailable_body)
                }"
            )
        }
    }
}

@Composable
private fun UnderstandingProtectionSection(
    coverageExpanded: Boolean,
    onToggle: () -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.protect_understanding_title))
        Spacer(modifier = Modifier.height(8.dp))
        ExpandableDetailsSection(
            title = stringResource(R.string.protect_coverage_toggle),
            subtitle = stringResource(R.string.protect_coverage_subtitle),
            expanded = coverageExpanded,
            onToggle = onToggle,
            toggleTestTag = "monitor_coverage_toggle"
        ) {
            Text(
                text = "Network visibility limits",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            val networkLimits = listOf(
                "Android Private DNS (DNS-over-TLS): When strict Private DNS is enabled in system settings, local DNS lookups cannot be observed.",
                "In-app DNS-over-HTTPS (DoH): Apps with built-in encrypted DNS bypass standard system DNS checks.",
                "Direct IP connections: Connections made directly to an IP address do not use domain names and are not visible to DNS checks.",
                "HTTPS encryption: Website contents and encrypted traffic are never read or decrypted.",
                "Application attribution: Matching a network query to a specific app is best-effort on Android.",
                "Android VPN slot limit: Android allows only one active VPN-based protection service at a time."
            )
            networkLimits.forEach { limit ->
                CheckCoverageRow(text = limit, executed = false)
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 12.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )

            Text(
                text = "Device settings restricted by Android",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            val deviceLimits = listOf(
                "USB debugging visibility: Modern Android restricts standard apps from reading USB debugging or Developer options reliably. This platform restriction is never treated as a security warning.",
                "Storage encryption visibility: Android does not expose storage encryption status to regular apps. This does not mean your storage is unencrypted."
            )
            deviceLimits.forEach { limit ->
                CheckCoverageRow(text = limit, executed = false)
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ObservableDeviceCheckRow(capability: CapabilityStatus) {
    val friendlyTitle = when (capability.id) {
        "posture_screen_lock" -> "Screen lock"
        "platform_os_patch" -> "Android version & security patch"
        else -> capability.title
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = friendlyTitle,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier
                    .align(Alignment.CenterVertically)
                    .padding(end = 8.dp)
            )
            FriendlyCapabilityPill(
                state = capability.state,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
        }
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = capability.detail,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
