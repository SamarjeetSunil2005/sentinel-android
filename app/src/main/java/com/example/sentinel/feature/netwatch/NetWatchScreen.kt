package com.example.sentinel.feature.netwatch

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.ContextCompat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.sentinel.core.designsystem.ActivityDotTimelineBar
import com.example.sentinel.core.designsystem.AdaptiveCardHeader
import com.example.sentinel.core.designsystem.ChartSegment
import com.example.sentinel.core.designsystem.CheckCoverageRow
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.HorizontalBarItem
import com.example.sentinel.core.designsystem.HorizontalCountBarList
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.LocalVpnConsentLauncher
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SegmentedDistributionBar
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.domain.platform.NetWatchVpnSessionStatus
import com.example.sentinel.domain.platform.NetWatchVpnState
import com.example.sentinel.engine.intel.CorrelationEngine
import com.example.sentinel.engine.intel.CrossModuleCorrelation
import com.example.sentinel.engine.network.DnsDomainStatRecord
import com.example.sentinel.engine.network.DnsObservationRecord
import com.example.sentinel.engine.network.DnsPolicyDecision
import com.example.sentinel.engine.network.NetworkConnectivitySnapshot
import com.example.sentinel.engine.network.PrivateDnsMode
import com.example.sentinel.engine.network.SecurityBlockedDomain

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NetWatchScreen(
    viewModel: NetWatchViewModel,
    onNavigateBack: (() -> Unit)? = null,
    onAddToCase: ((DnsObservationRecord) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val context = LocalContext.current
    val vpnConsentLauncher = LocalVpnConsentLauncher.current
    var limitsExpanded by remember { mutableStateOf(false) }
    var showVpnDisclosureDialog by remember { mutableStateOf(false) }

    val launchVpnConsentAndStart = {
        if (vpnConsentLauncher != null) {
            vpnConsentLauncher { granted ->
                viewModel.onVpnConsentResult(granted)
            }
        } else {
            viewModel.startLiveVpnMonitoring()
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { _ ->
        // Even if notification permission is declined, continue to Android VPN consent
        launchVpnConsentAndStart()
    }

    if (showVpnDisclosureDialog) {
        AlertDialog(
            onDismissRequest = { showVpnDisclosureDialog = false },
            modifier = Modifier.testTag("netwatch_vpn_consent_dialog"),
            title = { Text("Start local DNS VPN monitoring?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "SENTINEL uses Android's local VpnService API strictly on-device to inspect standard UDP DNS lookups (narrow split route 10.215.173.2/32 only) and block security-flagged domains with synthetic NXDOMAIN.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Text(
                        text = "• No traffic leaves your phone to SENTINEL servers — queries forward directly to your active network's DNS servers.\n" +
                            "• Non-DNS traffic stays outside the VPN tunnel.\n" +
                            "• Limitations: does not inspect HTTPS payloads, browser DNS-over-HTTPS (DoH), strict Private DNS (DoT), or direct IP connections.\n" +
                            "• Attribution is recorded honestly as SYSTEM_RESOLVER (Android does not expose reliable per-app DNS attribution).\n" +
                            "• Android permits only one active VPN at a time, and Play Store distribution requires Google Play VpnService policy review.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showVpnDisclosureDialog = false
                        val needsNotifPerm = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                            ContextCompat.checkSelfPermission(
                                context,
                                Manifest.permission.POST_NOTIFICATIONS
                            ) != PackageManager.PERMISSION_GRANTED
                        if (needsNotifPerm) {
                            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        } else {
                            launchVpnConsentAndStart()
                        }
                    },
                    modifier = Modifier.testTag("netwatch_vpn_consent_confirm")
                ) {
                    Text("Continue")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showVpnDisclosureDialog = false },
                    modifier = Modifier.testTag("netwatch_vpn_consent_cancel")
                ) {
                    Text("Cancel")
                }
            }
        )
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            if (onNavigateBack != null) {
                SentinelSubScreenTopBar(
                    title = "Network protection",
                    subtitle = "Connectivity overview & local DNS policy",
                    onNavigateBack = onNavigateBack,
                    backTestTag = "netwatch_back_button",
                    actions = {
                        val latestObs = state.recentObservations.firstOrNull()
                        if (latestObs != null && onAddToCase != null) {
                            IconButton(
                                onClick = { onAddToCase(latestObs) },
                                modifier = Modifier.testTag("netwatch_add_to_case_button")
                            ) {
                                Icon(
                                    imageVector = androidx.compose.material.icons.Icons.Filled.CreateNewFolder,
                                    contentDescription = "Add latest network observation to case"
                                )
                            }
                        }
                    }
                )
            }
        }
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .testTag("netwatch_screen"),
            contentPadding = if (onNavigateBack != null) {
                PaddingValues(
                    start = layout.horizontalPadding,
                    end = layout.horizontalPadding,
                    top = 8.dp,
                    bottom = layout.verticalPadding
                )
            } else {
                layout.screenPadding
            },
            verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
        ) {
            if (onNavigateBack == null) {
                item {
                    PageHeader(
                        title = "Network & DNS protection",
                        subtitle = "Check your active network settings, manage security-only domain blocks, and view cross-module indicator matches.",
                        leadingIcon = Icons.Filled.Language
                    )
                }
            }

            state.errorMessage?.let { err ->
                item {
                    SentinelCard(
                        containerColor = colors.criticalBg,
                        borderColor = colors.criticalFg.copy(alpha = 0.25f)
                    ) {
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.criticalFg
                        )
                    }
                }
            }

            state.statusBanner?.let { msg ->
                item {
                    SentinelCard(
                        containerColor = colors.infoBg,
                        borderColor = colors.infoFg.copy(alpha = 0.22f)
                    ) {
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.infoFg
                        )
                    }
                }
            }

            // 1. Live Network Overview (genuine ConnectivityManager telemetry)
            item {
                ActiveNetworkOverviewCard(
                    snapshot = state.snapshot,
                    isRefreshing = state.isRefreshing,
                    onRefresh = { viewModel.refreshNetwork() }
                )
            }

            // 2. Live Local DNS VPN Monitoring Card (explicit protection states + opt-in disclosure)
            item {
                LiveVpnMonitoringGateCard(
                    hasSnapshot = state.snapshot != null,
                    vpnStatus = state.vpnStatus,
                    hasOtherActiveVpn = state.snapshot?.hasActiveOtherVpn == true && !state.vpnStatus.isActive,
                    onRequestStartVpn = { showVpnDisclosureDialog = true },
                    onStopVpn = { viewModel.stopLiveVpnMonitoring() }
                )
            }

            // 3. Security-only Domain Blocklist + Offline DNS Policy Checker
            item {
                SecurityBlocklistAndPolicyCard(
                    blocklistInput = state.blocklistInput,
                    blockedDomains = state.blockedDomains,
                    policyTestInput = state.policyTestInput,
                    lastDecision = state.lastPolicyDecision,
                    isEvaluating = state.isEvaluatingPolicy,
                    onBlocklistInputChange = viewModel::onBlocklistInputChange,
                    onAddBlockedDomain = viewModel::addBlockedDomain,
                    onRemoveBlockedDomain = viewModel::removeBlockedDomain,
                    onPolicyTestInputChange = viewModel::onPolicyTestInputChange,
                    onTestPolicy = viewModel::testDnsPolicy
                )
            }

            // 4. Data-driven DNS Activity, Blocked/Allowed Summary & Top Observed Domains
            item {
                NetWatchVisualizationsCard(
                    observations = state.recentObservations,
                    topDomainStats = state.topDomainStats
                )
            }

            // 5. Recent DNS observations (progressive disclosure: collapsed & searchable by default)
            if (state.recentObservations.isNotEmpty()) {
                item {
                    RecentDnsObservationsSection(observations = state.recentObservations)
                }
            }

            // 6. Cross-Module Non-Causal Correlations
            item {
                CrossModuleCorrelationsSection(correlations = state.correlations)
            }

            // 6. Honest Android Network Coverage Disclosures
            item {
                ExpandableDetailsSection(
                    title = "Network visibility & Android limits",
                    subtitle = "Private DNS, encrypted browser DNS, direct IPs, and VPN slot rules",
                    expanded = limitsExpanded,
                    onToggle = { limitsExpanded = !limitsExpanded },
                    toggleTestTag = "netwatch_limits_toggle"
                ) {
                    val disclosures = listOf(
                        "Android Private DNS (DNS-over-TLS): When strict Private DNS is active, system DNS bypasses local UDP port 53 visibility.",
                        "Browser DNS-over-HTTPS (DoH): Apps with built-in encrypted DNS bypass standard Android DNS.",
                        "Hardcoded IP connections: Connections made directly to an IP address skip DNS lookups entirely.",
                        "HTTPS content: Sentinel never decrypts website traffic, passwords, or messages.",
                        "Single VPN slot: Android permits only one active VpnService at a time. Another VPN will conflict with local DNS filtering.",
                        "Security-only scope: Sentinel's DNS policy blocks only security-flagged domains—never general ads or marketing trackers."
                    )
                    disclosures.forEach { line ->
                        CheckCoverageRow(text = line, executed = false)
                    }
                }
            }
        }
    }
}

@Composable
private fun ActiveNetworkOverviewCard(
    snapshot: NetworkConnectivitySnapshot?,
    isRefreshing: Boolean,
    onRefresh: () -> Unit
) {
    val colors = LocalSentinelColors.current
    SentinelCard(modifier = Modifier.testTag("netwatch_overview_card")) {
        AdaptiveCardHeader(
            icon = Icons.Filled.Language,
            title = "Current network",
            iconContainerColor = MaterialTheme.colorScheme.surfaceVariant,
            iconTint = MaterialTheme.colorScheme.primary,
            trailingBadge = {
                val connected = snapshot != null && snapshot.isConnected
                StatusPill(
                    text = if (connected) snapshot.primaryTransport.displayName else "Offline",
                    backgroundColor = if (connected) colors.positiveBg else colors.mutedBg,
                    contentColor = if (connected) colors.positiveFg else colors.mutedFg
                )
            }
        )
        Spacer(modifier = Modifier.height(10.dp))

        if (snapshot == null) {
            Text(
                text = "Reading active Android network configuration…",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            KeyValueLine(
                label = "Connection",
                value = if (snapshot.isConnected) {
                    "${snapshot.primaryTransport.displayName} (${if (snapshot.isValidated) "Internet verified" else "Unvalidated"})"
                } else {
                    "Not connected"
                }
            )
            KeyValueLine(
                label = "Metered",
                value = if (snapshot.isMetered) "Yes" else "No"
            )
            KeyValueLine(
                label = "Private DNS",
                value = snapshot.privateDnsServerName?.let {
                    "${snapshot.privateDnsMode.displayName} ($it)"
                } ?: snapshot.privateDnsMode.displayName
            )
            KeyValueLine(
                label = "Active DNS servers",
                value = if (snapshot.dnsServers.isEmpty()) "None reported" else snapshot.dnsServers.joinToString(", "),
                monospaceValue = snapshot.dnsServers.isNotEmpty()
            )
            snapshot.interfaceName?.let {
                KeyValueLine("Network interface", it, monospaceValue = true)
            }

            if (snapshot.hasActiveOtherVpn) {
                Spacer(modifier = Modifier.height(8.dp))
                InformationalNotice(
                    text = "Another VPN is currently active on this device. Android allows only one VPN slot at a time.",
                    icon = Icons.Filled.Warning
                )
            }
            if (snapshot.privateDnsMode == PrivateDnsMode.STRICT_DOT) {
                Spacer(modifier = Modifier.height(8.dp))
                InformationalNotice(
                    text = "Strict Private DNS (${snapshot.privateDnsServerName}) is enabled. Encrypted system DNS queries bypass local DNS inspection.",
                    icon = Icons.Filled.Info
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))
        OutlinedButton(
            onClick = onRefresh,
            enabled = !isRefreshing,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("netwatch_refresh_button")
        ) {
            if (isRefreshing) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                Spacer(modifier = Modifier.width(8.dp))
            } else {
                Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
            }
            Text("Refresh network")
        }
    }
}

@Composable
private fun LiveVpnMonitoringGateCard(
    hasSnapshot: Boolean,
    vpnStatus: NetWatchVpnSessionStatus,
    hasOtherActiveVpn: Boolean,
    onRequestStartVpn: () -> Unit,
    onStopVpn: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val isRunning = vpnStatus.state == NetWatchVpnState.RUNNING
    val isStarting = vpnStatus.state == NetWatchVpnState.STARTING
    val isConflict = vpnStatus.state == NetWatchVpnState.CONFLICT_EXISTING_VPN || hasOtherActiveVpn

    val cardBg = when {
        isRunning -> colors.positiveBg.copy(alpha = 0.55f)
        vpnStatus.state == NetWatchVpnState.ERROR || vpnStatus.state == NetWatchVpnState.REVOKED ->
            colors.criticalBg.copy(alpha = 0.55f)
        else -> colors.warningBg.copy(alpha = 0.6f)
    }
    val cardBorder = when {
        isRunning -> colors.positiveFg.copy(alpha = 0.25f)
        vpnStatus.state == NetWatchVpnState.ERROR || vpnStatus.state == NetWatchVpnState.REVOKED ->
            colors.criticalFg.copy(alpha = 0.25f)
        else -> colors.warningFg.copy(alpha = 0.25f)
    }
    val accentFg = when {
        isRunning -> colors.positiveFg
        vpnStatus.state == NetWatchVpnState.ERROR || vpnStatus.state == NetWatchVpnState.REVOKED ->
            colors.criticalFg
        else -> colors.warningFg
    }
    val badgeText = when (vpnStatus.state) {
        NetWatchVpnState.RUNNING -> "Live DNS active"
        NetWatchVpnState.STARTING -> "Starting VPN…"
        NetWatchVpnState.REVOKED -> "Revoked"
        NetWatchVpnState.CONFLICT_EXISTING_VPN -> "VPN conflict"
        NetWatchVpnState.ERROR -> "Start failed"
        else -> "Device testing required"
    }
    val liveDnsMonitoringLabel = when (vpnStatus.state) {
        NetWatchVpnState.RUNNING -> "Active (local DNS VPN · SYSTEM_RESOLVER attribution)"
        NetWatchVpnState.STARTING -> "Establishing local DNS TUN…"
        NetWatchVpnState.REVOKED -> "Stopped (revoked by Android or another VPN)"
        NetWatchVpnState.CONFLICT_EXISTING_VPN -> "Unavailable (another VPN is active)"
        NetWatchVpnState.ERROR -> "Stopped (error starting TUN)"
        else -> "Not verified (awaiting physical-device PoC-0.3)"
    }
    val vpnProtectionLabel = when (vpnStatus.state) {
        NetWatchVpnState.RUNNING -> "Active (DNS-only split route 10.215.173.2/32)"
        NetWatchVpnState.STARTING -> "Starting…"
        else -> "Inactive"
    }

    SentinelCard(
        containerColor = cardBg,
        borderColor = cardBorder,
        modifier = Modifier.testTag("netwatch_vpn_gate_card")
    ) {
        AdaptiveCardHeader(
            icon = Icons.Filled.Shield,
            title = "Protection status",
            iconContainerColor = accentFg.copy(alpha = 0.14f),
            iconTint = accentFg,
            trailingBadge = {
                StatusPill(
                    text = badgeText,
                    backgroundColor = if (isRunning) colors.positiveBg else colors.warningBg,
                    contentColor = accentFg
                )
            }
        )
        Spacer(modifier = Modifier.height(10.dp))
        KeyValueLine(
            label = "Connectivity overview",
            value = if (hasSnapshot) "Completed" else "Pending"
        )
        KeyValueLine(
            label = "Live DNS monitoring",
            value = liveDnsMonitoringLabel
        )
        KeyValueLine(
            label = "VPN protection",
            value = vpnProtectionLabel
        )

        if (isRunning) {
            Spacer(modifier = Modifier.height(6.dp))
            KeyValueLine(
                label = "Live session counters",
                value = "${vpnStatus.queriesObserved} observed · ${vpnStatus.queriesBlocked} blocked · ${vpnStatus.upstreamFailures} upstream failed"
            )
            if (vpnStatus.activeUpstreamDns.isNotEmpty()) {
                KeyValueLine(
                    label = "Forwarded upstream DNS",
                    value = vpnStatus.activeUpstreamDns.joinToString(", "),
                    monospaceValue = true
                )
            }
            vpnStatus.lastQueriedDomain?.let { lastDomain ->
                KeyValueLine(
                    label = "Latest DNS query",
                    value = lastDomain,
                    monospaceValue = true
                )
            }
        }

        vpnStatus.coverageWarning?.let { warn ->
            Spacer(modifier = Modifier.height(8.dp))
            InformationalNotice(text = warn, icon = Icons.Filled.Info)
        }
        vpnStatus.errorMessage?.let { err ->
            Spacer(modifier = Modifier.height(8.dp))
            InformationalNotice(text = err, icon = Icons.Filled.Warning)
        }

        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = if (isRunning) {
                "Local split-DNS monitoring is routing standard UDP port 53 lookups through SENTINEL's on-device policy engine. Strict Private DNS (DoT), browser DoH, and direct IP connections bypass local UDP DNS."
            } else {
                "SENTINEL includes an opt-in local split-DNS VpnService (10.215.173.2/32) that forwards allowed lookups to your active network DNS and returns synthetic NXDOMAIN for security-blocked domains. Physical-device hardware validation (PoC-0.3) and Google Play VpnService review remain required before production claims."
            },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface
        )

        Spacer(modifier = Modifier.height(12.dp))
        if (isRunning || isStarting) {
            OutlinedButton(
                onClick = onStopVpn,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("netwatch_vpn_stop_button")
            ) {
                Icon(Icons.Filled.Stop, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Stop local DNS monitor")
            }
        } else {
            Button(
                onClick = onRequestStartVpn,
                enabled = !isConflict,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("netwatch_vpn_start_button")
            ) {
                Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(if (isConflict) "Disconnect active VPN first" else "Start local DNS monitor")
            }
        }
    }
}

@Composable
private fun SecurityBlocklistAndPolicyCard(
    blocklistInput: String,
    blockedDomains: List<SecurityBlockedDomain>,
    policyTestInput: String,
    lastDecision: DnsPolicyDecision?,
    isEvaluating: Boolean,
    onBlocklistInputChange: (String) -> Unit,
    onAddBlockedDomain: () -> Unit,
    onRemoveBlockedDomain: (Long) -> Unit,
    onPolicyTestInputChange: (String) -> Unit,
    onTestPolicy: () -> Unit
) {
    val colors = LocalSentinelColors.current
    SentinelCard {
        Text(
            text = "Security-only domain blocklist",
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "Domains added here are flagged immediately in Link Checking and matched by Sentinel's security-only DNS policy engine (no ad or tracker lists).",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = blocklistInput,
                onValueChange = onBlocklistInputChange,
                label = { Text("Domain to block") },
                placeholder = { Text("phish-site.example") },
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .testTag("netwatch_blocklist_input")
            )
            Button(
                onClick = onAddBlockedDomain,
                enabled = blocklistInput.isNotBlank(),
                modifier = Modifier.testTag("netwatch_blocklist_add_button")
            ) {
                Icon(Icons.Filled.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text("Add")
            }
        }

        if (blockedDomains.isNotEmpty()) {
            Spacer(modifier = Modifier.height(10.dp))
            blockedDomains.forEachIndexed { idx, entry ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = Icons.Filled.Block,
                        contentDescription = null,
                        tint = colors.criticalFg,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = entry.domain,
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = entry.sourceLabel,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(
                        onClick = { onRemoveBlockedDomain(entry.indicatorId) },
                        modifier = Modifier.testTag("netwatch_remove_domain_${entry.domain}")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.DeleteOutline,
                            contentDescription = "Remove ${entry.domain}",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                if (idx < blockedDomains.lastIndex) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                }
            }
        }

        HorizontalDivider(
            modifier = Modifier.padding(vertical = 14.dp),
            color = MaterialTheme.colorScheme.outlineVariant
        )

        Text(
            text = "Test DNS policy offline",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = policyTestInput,
                onValueChange = onPolicyTestInputChange,
                label = { Text("Domain to test") },
                placeholder = { Text("sub.phish-site.example") },
                singleLine = true,
                modifier = Modifier
                    .weight(1f)
                    .testTag("netwatch_policy_test_input")
            )
            OutlinedButton(
                onClick = onTestPolicy,
                enabled = !isEvaluating && policyTestInput.isNotBlank(),
                modifier = Modifier.testTag("netwatch_policy_test_button")
            ) {
                Text("Test")
            }
        }

        lastDecision?.let { decision ->
            Spacer(modifier = Modifier.height(10.dp))
            SentinelCard(
                containerColor = if (decision.isBlocked) colors.criticalBg else colors.positiveBg,
                borderColor = (if (decision.isBlocked) colors.criticalFg else colors.positiveFg).copy(alpha = 0.25f),
                modifier = Modifier.testTag("netwatch_policy_result")
            ) {
                StatusPill(
                    text = decision.action.displayName,
                    backgroundColor = if (decision.isBlocked) colors.criticalFg.copy(alpha = 0.14f) else colors.positiveFg.copy(alpha = 0.14f),
                    contentColor = if (decision.isBlocked) colors.criticalFg else colors.positiveFg
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = decision.normalizedDomain,
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = decision.reason,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                decision.syntheticNxdomainBytes?.let { bytes ->
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Synthetic RFC 1035 NXDOMAIN ready (${bytes.size} bytes, RCODE=3).",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = colors.criticalFg
                    )
                }
            }
        }
    }
}

@Composable
private fun NetWatchVisualizationsCard(
    observations: List<DnsObservationRecord>,
    topDomainStats: List<DnsDomainStatRecord>
) {
    val colors = LocalSentinelColors.current
    val primaryColor = MaterialTheme.colorScheme.primary
    val blockedFlags = remember(observations) {
        observations.map { it.action.name.startsWith("BLOCK") }
    }
    val blockedCount = remember(blockedFlags) { blockedFlags.count { it } }
    val allowedCount = blockedFlags.size - blockedCount

    val topDomainItems = remember(topDomainStats, colors, primaryColor) {
        topDomainStats.map { stat ->
            val valueText = if (stat.blockedCount > 0) {
                "${stat.totalCount} total · ${stat.blockedCount} blocked"
            } else {
                if (stat.totalCount == 1) "1 check · allowed" else "${stat.totalCount} checks · allowed"
            }
            HorizontalBarItem(
                label = stat.domain,
                primaryValue = stat.blockedCount,
                secondaryValue = stat.totalCount,
                valueText = valueText,
                primaryColor = colors.criticalFg,
                secondaryColor = primaryColor.copy(alpha = 0.45f),
                monospaceLabel = true
            )
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "DNS activity & statistics")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard(modifier = Modifier.testTag("netwatch_visualizations_card")) {
            SegmentedDistributionBar(
                title = "Blocked vs allowed checks",
                subtitle = if (observations.isNotEmpty()) {
                    "Based strictly on your ${observations.size} recorded DNS policy evaluations."
                } else {
                    null
                },
                segments = listOf(
                    ChartSegment("Allowed", allowedCount, colors.positiveFg),
                    ChartSegment("Blocked", blockedCount, colors.criticalFg)
                ),
                emptyMessage = "No DNS policy evaluations recorded yet.",
                barTestTag = "netwatch_blocked_stats_bar"
            )

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 12.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )

            Text(
                text = "Recorded check timeline",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            ActivityDotTimelineBar(
                entries = blockedFlags,
                blockedLabel = "blocked",
                allowedLabel = "allowed",
                emptyMessage = "Run an offline DNS policy test above to see chronological results.",
                testTagName = "netwatch_dns_timeline"
            )

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 12.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )

            Text(
                text = "Top observed domains",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            HorizontalCountBarList(
                items = topDomainItems,
                emptyMessage = "No observed domains recorded yet. Run an offline DNS policy test above to populate domain counts.",
                chartTestTag = "netwatch_top_domains_chart"
            )
        }
    }
}

@Composable
private fun RecentDnsObservationsSection(observations: List<DnsObservationRecord>) {
    val colors = LocalSentinelColors.current
    var expanded by remember { mutableStateOf(false) }
    var searchQuery by remember { mutableStateOf("") }
    val filtered = remember(observations, searchQuery) {
        val q = searchQuery.trim().lowercase()
        if (q.isEmpty()) observations
        else observations.filter { it.domain.lowercase().contains(q) || it.modeLabel.lowercase().contains(q) }
    }

    ExpandableDetailsSection(
        title = "Recent DNS log (${observations.size})",
        subtitle = "Expand to search and inspect individual DNS evaluations",
        expanded = expanded,
        onToggle = { expanded = !expanded },
        toggleTestTag = "netwatch_recent_log_toggle"
    ) {
        OutlinedTextField(
            value = searchQuery,
            onValueChange = { searchQuery = it },
            label = { Text("Filter domains") },
            singleLine = true,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("netwatch_recent_log_search")
        )
        Spacer(modifier = Modifier.height(8.dp))
        if (filtered.isEmpty()) {
            Text(
                text = "No matching DNS entries.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            filtered.take(25).forEachIndexed { idx, obs ->
                val blocked = obs.action.name.startsWith("BLOCK")
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = obs.domain,
                            style = MaterialTheme.typography.bodyMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = "${obs.modeLabel} · ${SentinelCopy.friendlyDate(obs.observedAtUtcMs)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    StatusPill(
                        text = if (blocked) "Blocked" else "Allowed",
                        backgroundColor = if (blocked) colors.criticalBg else colors.positiveBg,
                        contentColor = if (blocked) colors.criticalFg else colors.positiveFg
                    )
                }
                if (idx < minOf(filtered.size, 25) - 1) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CrossModuleCorrelationsSection(correlations: List<CrossModuleCorrelation>) {
    val colors = LocalSentinelColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("netwatch_correlations_section")
    ) {
        SectionHeading(
            title = if (correlations.isEmpty()) {
                "Cross-module indicator matches"
            } else {
                "Cross-module indicator matches (${correlations.size})"
            }
        )
        Spacer(modifier = Modifier.height(8.dp))

        if (correlations.isEmpty()) {
            FriendlyEmptyState(
                icon = Icons.Filled.Hub,
                title = "No shared indicators across modules yet",
                body = "When the same domain, IP address, or URL appears in both a File check, Link check, or Network policy check, Sentinel highlights the shared indicator here without assuming causation."
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                correlations.forEach { corr ->
                    SentinelCard(
                        containerColor = colors.infoBg.copy(alpha = 0.55f),
                        borderColor = colors.infoFg.copy(alpha = 0.25f)
                    ) {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            StatusPill(
                                text = corr.indicatorType.name,
                                backgroundColor = colors.infoBg,
                                contentColor = colors.infoFg
                            )
                            corr.subjectKinds.forEach { kind ->
                                StatusPill(
                                    text = CorrelationEngine.friendlySubjectKind(kind),
                                    backgroundColor = MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = MaterialTheme.colorScheme.onSurface
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = corr.indicatorValue,
                            style = MaterialTheme.typography.titleSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = corr.explanation,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}
