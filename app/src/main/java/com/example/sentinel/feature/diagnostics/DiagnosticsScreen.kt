package com.example.sentinel.feature.diagnostics

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Error
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryScrollableTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.CompactMetricGrid
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyCapabilityPill
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.OverviewMetricTileData
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.diagnostics.AuditChainStatus
import com.example.sentinel.engine.diagnostics.AuditLogRecord
import com.example.sentinel.engine.diagnostics.DiagnosticExportFormat
import com.example.sentinel.engine.diagnostics.DiagnosticExportOptions
import com.example.sentinel.engine.diagnostics.DiagnosticHealthStatus
import com.example.sentinel.engine.diagnostics.DiagnosticLogEntry
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.OperationRun
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.SelfTestCheckResult
import com.example.sentinel.engine.diagnostics.SelfTestCheckStatus
import com.example.sentinel.engine.diagnostics.SlowestStagesSummary
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.SourceModule

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsScreen(
    viewModel: DiagnosticsViewModel,
    onOpenOperationDetail: (String) -> Unit,
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val context = LocalContext.current

    LaunchedEffect(state.pendingShare) {
        val share = state.pendingShare ?: return@LaunchedEffect
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = share.mimeType
            putExtra(Intent.EXTRA_STREAM, Uri.parse(share.uriString))
            putExtra(Intent.EXTRA_SUBJECT, "SENTINEL Diagnostics (${share.fileName})")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        runCatching {
            context.startActivity(Intent.createChooser(sendIntent, "Share redacted diagnostics"))
        }
        viewModel.consumePendingShare()
    }

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("diagnostics_screen"),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            SentinelSubScreenTopBar(
                title = "Diagnostics & Logs",
                subtitle = "Local observability, audit integrity & exports",
                onNavigateBack = onNavigateBack,
                backTestTag = "diagnostics_back_button"
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
        ) {
            PrimaryScrollableTabRow(
                selectedTabIndex = state.selectedTab.ordinal,
                containerColor = MaterialTheme.colorScheme.surface,
                edgePadding = layout.horizontalPadding
            ) {
                DiagnosticsTab.entries.forEach { tab ->
                    Tab(
                        selected = state.selectedTab == tab,
                        onClick = { viewModel.selectTab(tab) },
                        text = {
                            Text(
                                text = tab.label,
                                maxLines = 1,
                                softWrap = false
                            )
                        },
                        modifier = Modifier.testTag(tab.testTag)
                    )
                }
            }

            state.bannerMessage?.let { msg ->
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = layout.horizontalPadding, vertical = 8.dp)
                ) {
                    SentinelCard(
                        containerColor = colors.infoBg,
                        borderColor = colors.infoFg.copy(alpha = 0.25f),
                        modifier = Modifier.testTag("diagnostics_banner")
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.infoFg,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = viewModel::clearBannerMessage,
                                modifier = Modifier.size(48.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Close,
                                    contentDescription = "Dismiss",
                                    tint = colors.infoFg
                                )
                            }
                        }
                    }
                }
            }

            when (state.selectedTab) {
                DiagnosticsTab.OVERVIEW -> DiagnosticsOverviewTab(
                    state = state,
                    onVerifyAudit = viewModel::verifyAuditChain,
                    onRunCleanup = viewModel::runRetentionCleanup,
                    onToggleDebugLogging = viewModel::setDebugLoggingEnabled,
                    onOpenOperationDetail = onOpenOperationDetail
                )
                DiagnosticsTab.OPERATIONS -> DiagnosticsOperationsTab(
                    state = state,
                    onSearchChange = viewModel::setOperationSearchQuery,
                    onSelectModule = viewModel::setOperationModuleFilter,
                    onSelectStatus = viewModel::setOperationStatusFilter,
                    onOpenOperationDetail = onOpenOperationDetail
                )
                DiagnosticsTab.LOGS -> DiagnosticsLogsTab(
                    state = state,
                    onSelectCategory = viewModel::selectLogCategory,
                    onLoadMore = viewModel::loadMoreLogs,
                    onOpenOperationDetail = onOpenOperationDetail
                )
                DiagnosticsTab.SELF_TEST -> DiagnosticsSelfTestTab(
                    state = state,
                    onRunSelfTest = viewModel::runSelfTest,
                    onOpenOperationDetail = onOpenOperationDetail
                )
                DiagnosticsTab.EXPORT -> DiagnosticsExportTab(
                    state = state,
                    onUpdateOptions = viewModel::updateExportOptions,
                    onRefreshPreview = viewModel::refreshExportPreview,
                    onShare = viewModel::exportAndShare
                )
            }
        }
    }
}

private data class DiagnosticStatusCardData(
    val title: String,
    val statusLabel: String,
    val detail: String,
    val tone: StatusTone,
    val testTag: String
)

private enum class StatusTone {
    POSITIVE, INFO, WARNING, CRITICAL, MUTED
}

@Composable
private fun DiagnosticsOverviewTab(
    state: DiagnosticsUiState,
    onVerifyAudit: () -> Unit,
    onRunCleanup: () -> Unit,
    onToggleDebugLogging: (Boolean) -> Unit,
    onOpenOperationDetail: (String) -> Unit
) {
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    var auditHistoryExpanded by remember { mutableStateOf(false) }
    var storageExpanded by remember { mutableStateOf(false) }
    var capabilitiesExpanded by remember { mutableStateOf(false) }

    val summary = state.storageSummary
    val auditVer = state.auditVerification

    val statusCards = remember(state, summary, auditVer) {
        val dbCard = DiagnosticStatusCardData(
            title = "Database",
            statusLabel = if (summary?.databaseOpen == true) "Available" else "Inspecting",
            detail = if (summary?.databaseOpen == true) {
                "Room v${summary.schemaVersion} open · ${SentinelFormatters.formatBytes(summary.databaseBytes)}"
            } else {
                "Inspecting local Room database…"
            },
            tone = if (summary?.databaseOpen == true) StatusTone.POSITIVE else StatusTone.MUTED,
            testTag = "diag_status_card_database"
        )

        val deepParserCap = state.capabilities.firstOrNull { it.id == "filesleuth_isolated_parsers" }
        val fileEngineCard = DiagnosticStatusCardData(
            title = "File analysis engine",
            statusLabel = "Partial",
            detail = "Basic checks (hashing, container & magic bytes, workbench) available. Deep isolated parsers: ${deepParserCap?.state?.name?.lowercase()?.replaceFirstChar { it.uppercase() } ?: "Unavailable"} (PoC-0.2).",
            tone = StatusTone.INFO,
            testTag = "diag_status_card_file_engine"
        )

        val deviceAuditCard = DiagnosticStatusCardData(
            title = "Device audit",
            statusLabel = "Available",
            detail = "On-device PackageManager inventory, permissions, and observable security posture checks.",
            tone = StatusTone.POSITIVE,
            testTag = "diag_status_card_device_audit"
        )

        val phishLensCard = DiagnosticStatusCardData(
            title = "PhishLens",
            statusLabel = "Conditional",
            detail = "Static URL, punycode, and lookalike analysis available. Live camera QR scanning requires PoC-0.5.",
            tone = StatusTone.INFO,
            testTag = "diag_status_card_phishlens"
        )

        val netWatchCard = DiagnosticStatusCardData(
            title = "NetWatch",
            statusLabel = "Conditional",
            detail = "Connectivity overview available · Live DNS monitoring: not verified (PoC-0.3) · VPN protection: inactive.",
            tone = StatusTone.WARNING,
            testTag = "diag_status_card_netwatch"
        )

        val recorderCard = when (state.healthStatus) {
            DiagnosticHealthStatus.HEALTHY -> DiagnosticStatusCardData(
                title = "Operation recorder",
                statusLabel = "Available",
                detail = "Local operation timeline recording active (${state.totalOperationCount} run(s)). Recorder status does not measure security coverage.",
                tone = StatusTone.POSITIVE,
                testTag = "diag_status_card_recorder"
            )
            DiagnosticHealthStatus.DEGRADED -> DiagnosticStatusCardData(
                title = "Operation recorder",
                statusLabel = "Partial",
                detail = "Local operation recording degraded; some timeline writes failed.",
                tone = StatusTone.WARNING,
                testTag = "diag_status_card_recorder"
            )
            DiagnosticHealthStatus.UNAVAILABLE -> DiagnosticStatusCardData(
                title = "Operation recorder",
                statusLabel = "Unavailable",
                detail = "Operation recorder is unavailable.",
                tone = StatusTone.CRITICAL,
                testTag = "diag_status_card_recorder"
            )
        }

        val auditCard = when (auditVer?.status) {
            AuditChainStatus.VALID -> DiagnosticStatusCardData(
                title = "Audit-chain verification",
                statusLabel = "Available",
                detail = "Local audit-chain verification passed for ${auditVer.checkedCount} records.",
                tone = StatusTone.POSITIVE,
                testTag = "diag_status_card_audit_chain"
            )
            AuditChainStatus.EMPTY -> DiagnosticStatusCardData(
                title = "Audit-chain verification",
                statusLabel = "Not tested",
                detail = "No local audit records written yet.",
                tone = StatusTone.MUTED,
                testTag = "diag_status_card_audit_chain"
            )
            AuditChainStatus.BROKEN -> DiagnosticStatusCardData(
                title = "Audit-chain verification",
                statusLabel = "Error",
                detail = "Hash chain mismatch detected at record #${auditVer.firstBrokenRecordId}.",
                tone = StatusTone.CRITICAL,
                testTag = "diag_status_card_audit_chain"
            )
            else -> DiagnosticStatusCardData(
                title = "Audit-chain verification",
                statusLabel = "Not tested",
                detail = "Verifying local SHA-256 audit chain…",
                tone = StatusTone.MUTED,
                testTag = "diag_status_card_audit_chain"
            )
        }

        val selfTestCard = when {
            state.latestSelfTest != null -> {
                val st = state.latestSelfTest
                val tone = when (st.derivedStatus) {
                    SelfTestCheckStatus.PASS -> StatusTone.POSITIVE
                    SelfTestCheckStatus.WARN -> StatusTone.WARNING
                    SelfTestCheckStatus.FAIL -> StatusTone.CRITICAL
                    SelfTestCheckStatus.NOT_TESTED, SelfTestCheckStatus.UNAVAILABLE -> StatusTone.MUTED
                }
                DiagnosticStatusCardData(
                    title = "Last self-test",
                    statusLabel = st.derivedStatus.name.replace('_', ' ').lowercase().replaceFirstChar { it.uppercase() },
                    detail = "${st.passedCount} passed · ${st.warnCount} warn · ${st.failCount} failed · ${st.notTestedCount} not tested/unavailable",
                    tone = tone,
                    testTag = "diag_status_card_self_test"
                )
            }
            state.lastSelfTestOperation != null -> {
                val op = state.lastSelfTestOperation
                DiagnosticStatusCardData(
                    title = "Last self-test",
                    statusLabel = op.status.name.lowercase().replaceFirstChar { it.uppercase() },
                    detail = "Recorded ${SentinelFormatters.formatUtcTimestamp(op.startedAtUtcMs)} · ${op.summaryText}",
                    tone = StatusTone.INFO,
                    testTag = "diag_status_card_self_test"
                )
            }
            else -> DiagnosticStatusCardData(
                title = "Last self-test",
                statusLabel = "Not tested",
                detail = "Self-test has not been run. No self-test result available.",
                tone = StatusTone.MUTED,
                testTag = "diag_status_card_self_test"
            )
        }

        listOf(
            dbCard,
            fileEngineCard,
            deviceAuditCard,
            phishLensCard,
            netWatchCard,
            recorderCard,
            auditCard,
            selfTestCard
        )
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("diag_overview_list"),
        contentPadding = PaddingValues(
            start = layout.horizontalPadding,
            end = layout.horizontalPadding,
            top = 8.dp,
            bottom = layout.verticalPadding
        ),
        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
    ) {
        item {
            val overallHeadline = when {
                state.healthStatus == DiagnosticHealthStatus.UNAVAILABLE -> "Unable to verify"
                state.healthStatus == DiagnosticHealthStatus.DEGRADED ||
                    auditVer?.status == AuditChainStatus.BROKEN ||
                    state.recentErrorCount24h > 0 -> "Attention needed"
                else -> "Healthy"
            }
            val (healthBg, healthFg, healthLabel) = when (overallHeadline) {
                "Healthy" -> Triple(colors.positiveBg, colors.positiveFg, "Healthy")
                "Attention needed" -> Triple(colors.warningBg, colors.warningFg, "Attention needed")
                else -> Triple(colors.mutedBg, colors.mutedFg, "Unable to verify")
            }
            SentinelCard(modifier = Modifier.testTag("diag_overview_health_card")) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Diagnostics Overview",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "App v${state.appVersion} · ${state.environmentLabel}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    StatusPill(text = healthLabel, backgroundColor = healthBg, contentColor = healthFg)
                }
                Spacer(modifier = Modifier.height(12.dp))
                CompactMetricGrid(
                    tiles = listOf(
                        OverviewMetricTileData(
                            label = "Operations",
                            value = state.totalOperationCount.toString(),
                            supportingText = "Recorded runs",
                            accentColor = MaterialTheme.colorScheme.primary,
                            containerColor = colors.subtleSurface,
                            testTag = "diag_metric_ops"
                        ),
                        OverviewMetricTileData(
                            label = "Errors (24h)",
                            value = state.recentErrorCount24h.toString(),
                            supportingText = if (state.recentErrorCount24h == 0) {
                                "No diagnostic errors recorded"
                            } else {
                                "Diagnostic errors"
                            },
                            accentColor = if (state.recentErrorCount24h > 0) colors.criticalFg else colors.infoFg,
                            containerColor = if (state.recentErrorCount24h > 0) {
                                colors.criticalBg.copy(alpha = 0.55f)
                            } else {
                                colors.infoBg.copy(alpha = 0.5f)
                            },
                            testTag = "diag_metric_errors"
                        ),
                        OverviewMetricTileData(
                            label = "Quarantine",
                            value = (summary?.quarantineFileCount ?: 0).toString(),
                            supportingText = SentinelFormatters.formatBytes(summary?.quarantineBytes ?: 0L),
                            accentColor = colors.infoFg,
                            containerColor = colors.infoBg.copy(alpha = 0.5f),
                            testTag = "diag_metric_quarantine"
                        ),
                        OverviewMetricTileData(
                            label = "Audit rows",
                            value = (summary?.auditLogCount ?: 0).toString(),
                            supportingText = auditVer?.status?.name ?: "PENDING",
                            accentColor = MaterialTheme.colorScheme.onSurface,
                            containerColor = colors.subtleSurface,
                            testTag = "diag_metric_audit"
                        )
                    )
                )
            }
        }

        // 8 Distinct Subsystem Status Cards (§8)
        item {
            SectionHeading(title = "Subsystem status (8 checks)")
            Spacer(modifier = Modifier.height(6.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                statusCards.forEach { card ->
                    val (bg, fg) = statusToneColors(card.tone)
                    SentinelCard(modifier = Modifier.testTag(card.testTag)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = card.title,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            StatusPill(
                                text = card.statusLabel,
                                backgroundColor = bg,
                                contentColor = fg
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = card.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        // Last failure / interruption notice if present
        state.lastFailedOperation?.let { failed ->
            item {
                SentinelCard(
                    onClick = { onOpenOperationDetail(failed.id) },
                    containerColor = colors.warningBg.copy(alpha = 0.55f),
                    borderColor = colors.warningFg.copy(alpha = 0.25f),
                    modifier = Modifier.testTag("diag_last_failed_card")
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Most recent ${failed.status.name.lowercase()} operation",
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.warningFg,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "${failed.operationType.displayLabel} · ${failed.summaryCode}",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = failed.summaryText,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                            contentDescription = "Inspect operation",
                            tint = colors.warningFg
                        )
                    }
                }
            }
        }

        // Slowest stages summary (V4)
        item(key = "diag_slowest_stages_section") {
            SlowestStagesCard(summary = state.slowestStages)
        }

        // Storage & Retention (Progressive Disclosure)
        item {
            ExpandableDetailsSection(
                title = "Storage & retention details",
                subtitle = if (summary?.databaseOpen == true) {
                    "Room v${summary.schemaVersion} · ${SentinelFormatters.formatBytes(summary.databaseBytes)} · cleanup controls"
                } else {
                    "Database, quarantine storage & retention cleanup"
                },
                expanded = storageExpanded,
                onToggle = { storageExpanded = !storageExpanded },
                toggleTestTag = "diag_storage_toggle"
            ) {
                KeyValueLine(
                    "Room database",
                    if (summary?.databaseOpen == true) "Open (schema v${summary.schemaVersion})" else "Inspecting…"
                )
                KeyValueLine(
                    "Database size",
                    SentinelFormatters.formatBytes(summary?.databaseBytes ?: 0L),
                    monospaceValue = true
                )
                KeyValueLine(
                    "Quarantine directory",
                    if (summary?.quarantineDirWritable == true) "Writable" else "Not verified"
                )
                KeyValueLine(
                    "Diagnostic steps / logs",
                    "${summary?.operationStepCount ?: 0} steps · ${summary?.diagnosticLogCount ?: 0} logs"
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onRunCleanup,
                    enabled = !state.isRunningCleanup,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("diag_run_cleanup_button")
                ) {
                    Icon(Icons.Filled.DeleteSweep, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(if (state.isRunningCleanup) "Cleaning up…" else "Run retention cleanup now")
                }
            }
        }

        // Audit Hash Chain Verification Card
        item {
            SectionHeading(title = "Local Audit Log Integrity")
            Spacer(modifier = Modifier.height(6.dp))
            SentinelCard(modifier = Modifier.testTag("diag_audit_card")) {
                val (badgeBg, badgeFg) = when (auditVer?.status) {
                    AuditChainStatus.VALID -> colors.positiveBg to colors.positiveFg
                    AuditChainStatus.BROKEN -> colors.criticalBg to colors.criticalFg
                    AuditChainStatus.EMPTY -> colors.infoBg to colors.infoFg
                    else -> colors.mutedBg to colors.mutedFg
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.VerifiedUser,
                            contentDescription = null,
                            tint = badgeFg,
                            modifier = Modifier.size(20.dp)
                        )
                        Text(
                            text = "SHA-256 hash chain",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    StatusPill(
                        text = auditVer?.status?.name ?: "CHECKING",
                        backgroundColor = badgeBg,
                        contentColor = badgeFg,
                        modifier = Modifier.testTag("diag_audit_status_pill")
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                val auditStatusSentence = when (auditVer?.status) {
                    AuditChainStatus.VALID ->
                        "Local audit-chain verification passed for ${auditVer.checkedCount} records."
                    AuditChainStatus.EMPTY ->
                        "No local audit records written yet."
                    AuditChainStatus.BROKEN ->
                        auditVer.detail
                    AuditChainStatus.UNAVAILABLE ->
                        auditVer.detail
                    null ->
                        "Verifying local audit chain…"
                }
                Text(
                    text = auditStatusSentence,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(8.dp))
                InformationalNotice(
                    text = "Local SHA-256 chain detects accidental or casual local modification only. It is not a hardware-backed audit store and cannot defend against privileged direct SQLite modification; Complete Wipe clears all local audit records."
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onVerifyAudit,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("diag_verify_audit_button")
                ) {
                    Text("Verify audit chain")
                }
                if (state.recentAuditRecords.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    ExpandableDetailsSection(
                        title = "Recent audit entries (${state.recentAuditRecords.size})",
                        subtitle = "Security-relevant local configuration & data actions",
                        expanded = auditHistoryExpanded,
                        onToggle = { auditHistoryExpanded = !auditHistoryExpanded },
                        toggleTestTag = "diag_audit_history_toggle"
                    ) {
                        state.recentAuditRecords.take(15).forEach { rec ->
                            AuditRecordCompactRow(rec = rec)
                        }
                    }
                }
            }
        }

        // Verbose Diagnostic Logging Toggle
        item {
            SectionHeading(title = "Logging Controls")
            Spacer(modifier = Modifier.height(6.dp))
            SentinelCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 12.dp)
                    ) {
                        Text(
                            text = "Verbose debug logging",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Off by default. Captures extra local DEBUG entries while continuing to redact private fields.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = state.debugLoggingEnabled,
                        onCheckedChange = onToggleDebugLogging,
                        modifier = Modifier.testTag("diag_debug_logging_switch")
                    )
                }
            }
        }

        // Module Capabilities (Progressive Disclosure)
        item {
            ExpandableDetailsSection(
                title = "Module capabilities (${state.capabilities.size})",
                subtitle = "Detailed platform & runtime capability audit",
                expanded = capabilitiesExpanded,
                onToggle = { capabilitiesExpanded = !capabilitiesExpanded },
                toggleTestTag = "diag_capabilities_toggle"
            ) {
                state.capabilities.forEachIndexed { idx, cap ->
                    if (idx > 0) {
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 8.dp),
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 8.dp)
                        ) {
                            Text(
                                text = cap.title,
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = cap.detail,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        FriendlyCapabilityPill(state = cap.state)
                    }
                }
            }
        }
    }
}

@Composable
private fun SlowestStagesCard(summary: SlowestStagesSummary?) {
    val colors = LocalSentinelColors.current
    SentinelCard(modifier = Modifier.testTag("diag_slowest_stages_card")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = "Slowest stages",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "${summary?.windowLabel ?: "Last 30 days"} · grouped by operation type & stage",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            StatusPill(
                text = if (summary?.hasEnoughSamples == true) {
                    "${summary.operationCountSampled} runs"
                } else {
                    "Need ≥${summary?.minSamplesRequired ?: 3} runs"
                },
                backgroundColor = colors.subtleSurface,
                contentColor = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        if (summary == null || !summary.hasEnoughSamples) {
            Text(
                text = "Not enough timed samples yet (needs at least ${summary?.minSamplesRequired ?: 3} completed runs of the same operation type to compute reliable median and p95 durations).",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("diag_slowest_stages_empty")
            )
        } else {
            val maxP95 = summary.stats.maxOf { it.p95Ms }.coerceAtLeast(1L).toFloat()
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                summary.stats.forEach { stat ->
                    val fraction = (stat.p95Ms.toFloat() / maxP95).coerceIn(0.05f, 1f)
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("diag_slowest_stage_${stat.operationType.name.lowercase()}_${stat.stageCode.lowercase()}"),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${stat.operationType.displayLabel} · ${stat.stageLabel}",
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            Text(
                                text = "med ${stat.medianMs} ms · p95 ${stat.p95Ms} ms (n=${stat.sampleCount})",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp)
                                .clip(RoundedCornerShape(4.dp))
                                .background(MaterialTheme.colorScheme.surfaceContainerHighest)
                        ) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth(fraction)
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(MaterialTheme.colorScheme.primary)
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AuditRecordCompactRow(rec: AuditLogRecord) {
    Column(modifier = Modifier.padding(vertical = 4.dp)) {
        Text(
            text = "#${rec.id} · ${rec.action} (${rec.actor})",
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = "${SentinelFormatters.formatUtcTimestamp(rec.atUtcMs)} · hash=${rec.hash.take(12)}…",
            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun DiagnosticsOperationsTab(
    state: DiagnosticsUiState,
    onSearchChange: (String) -> Unit,
    onSelectModule: (SourceModule?) -> Unit,
    onSelectStatus: (OperationStatus?) -> Unit,
    onOpenOperationDetail: (String) -> Unit
) {
    val layout = LocalSentinelLayout.current

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("diag_operations_list"),
        contentPadding = PaddingValues(
            start = layout.horizontalPadding,
            end = layout.horizontalPadding,
            top = 8.dp,
            bottom = layout.verticalPadding
        ),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            OutlinedTextField(
                value = state.operationSearchQuery,
                onValueChange = onSearchChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("diag_ops_search_input"),
                singleLine = true,
                placeholder = { Text("Search by operation ID, trace ID, or code") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) }
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = state.operationStatusFilter == null,
                    onClick = { onSelectStatus(null) },
                    label = { Text("All statuses") },
                    modifier = Modifier.testTag("diag_status_filter_all")
                )
                listOf(
                    OperationStatus.SUCCESS,
                    OperationStatus.PARTIAL,
                    OperationStatus.FAILED,
                    OperationStatus.CANCELLED,
                    OperationStatus.INTERRUPTED
                ).forEach { st ->
                    FilterChip(
                        selected = state.operationStatusFilter == st,
                        onClick = { onSelectStatus(if (state.operationStatusFilter == st) null else st) },
                        label = { Text(st.name.lowercase().replaceFirstChar { it.uppercase() }) },
                        modifier = Modifier.testTag("diag_status_filter_${st.name.lowercase()}")
                    )
                }
            }
            Spacer(modifier = Modifier.height(4.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                FilterChip(
                    selected = state.operationModuleFilter == null,
                    onClick = { onSelectModule(null) },
                    label = { Text("All modules") }
                )
                listOf(
                    SourceModule.FILE to "Files",
                    SourceModule.DEVICE to "Device",
                    SourceModule.URL to "Links",
                    SourceModule.NETWORK to "Network",
                    SourceModule.SYSTEM to "System"
                ).forEach { (mod, label) ->
                    FilterChip(
                        selected = state.operationModuleFilter == mod,
                        onClick = { onSelectModule(if (state.operationModuleFilter == mod) null else mod) },
                        label = { Text(label) }
                    )
                }
            }
        }

        if (state.operations.isEmpty()) {
            item {
                FriendlyEmptyState(
                    icon = Icons.Filled.Info,
                    title = "No matching operations",
                    body = "Run a file check, device audit, link check, or self-test to inspect its recorded execution timeline here."
                )
            }
        } else {
            items(state.operations, key = { it.id }) { run ->
                OperationRunCard(run = run, onClick = { onOpenOperationDetail(run.id) })
            }
        }
    }
}

@Composable
private fun OperationRunCard(
    run: OperationRun,
    onClick: () -> Unit
) {
    val durationLabel = when {
        run.durationMs != null -> "${run.durationMs} ms"
        run.status == OperationStatus.RUNNING -> "Running"
        else -> "Unavailable"
    }
    SentinelCard(
        onClick = onClick,
        modifier = Modifier.testTag("diag_op_card_${run.id}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = run.operationType.displayLabel,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "${SentinelFormatters.formatUtcTimestamp(run.startedAtUtcMs)} · $durationLabel",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            OperationStatusPill(status = run.status)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = run.summaryText.ifBlank { run.summaryCode },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
        Spacer(modifier = Modifier.height(6.dp))
        val limitSuffix = if (run.limitsHitCount > 0) " · Limits hit: ${run.limitsHitCount}" else ""
        Text(
            text = "Security checks: ${run.checksRunCount} run · ${run.checksSkippedCount} skipped · Findings: ${run.findingsCount}$limitSuffix",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun DiagnosticsLogsTab(
    state: DiagnosticsUiState,
    onSelectCategory: (DiagnosticsLogFilterCategory) -> Unit,
    onLoadMore: () -> Unit,
    onOpenOperationDetail: (String) -> Unit
) {
    val layout = LocalSentinelLayout.current
    val category = state.logCategoryFilter
    var logSearchQuery by remember { mutableStateOf("") }

    val filteredLogs = remember(state.logs, category, logSearchQuery) {
        val byCat = when (category) {
            DiagnosticsLogFilterCategory.ALL,
            DiagnosticsLogFilterCategory.ERRORS,
            DiagnosticsLogFilterCategory.WARNINGS -> state.logs
            DiagnosticsLogFilterCategory.FILE_ANALYSIS -> state.logs.filter { log ->
                val c = "${log.component} ${log.code}".uppercase()
                c.contains("FILE") || c.contains("SLEUTH") || c.contains("WORKBENCH") || c.contains("QUARANTINE")
            }
            DiagnosticsLogFilterCategory.DEVICE_SECURITY -> state.logs.filter { log ->
                val c = "${log.component} ${log.code}".uppercase()
                c.contains("DEVICE") || c.contains("PACKAGE") || c.contains("AUDIT_APP")
            }
            DiagnosticsLogFilterCategory.PHISHLENS -> state.logs.filter { log ->
                val c = "${log.component} ${log.code}".uppercase()
                c.contains("URL") || c.contains("PHISH") || c.contains("LINK") || c.contains("QR")
            }
            DiagnosticsLogFilterCategory.NETWATCH -> state.logs.filter { log ->
                val c = "${log.component} ${log.code}".uppercase()
                c.contains("NET") || c.contains("DNS") || c.contains("VPN")
            }
            DiagnosticsLogFilterCategory.DATABASE -> state.logs.filter { log ->
                val c = "${log.component} ${log.code}".uppercase()
                c.contains("ROOM") || c.contains("DB") || c.contains("SQL") || c.contains("STORAGE") || c.contains("RETENTION")
            }
            DiagnosticsLogFilterCategory.OPERATIONS,
            DiagnosticsLogFilterCategory.AUDIT -> emptyList()
        }
        val q = logSearchQuery.trim()
        if (q.isEmpty()) {
            byCat
        } else {
            byCat.filter { log ->
                log.message.contains(q, ignoreCase = true) ||
                    log.code.contains(q, ignoreCase = true) ||
                    log.component.contains(q, ignoreCase = true)
            }
        }
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("diag_logs_list"),
        contentPadding = PaddingValues(
            start = layout.horizontalPadding,
            end = layout.horizontalPadding,
            top = 8.dp,
            bottom = layout.verticalPadding
        ),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            OutlinedTextField(
                value = logSearchQuery,
                onValueChange = { logSearchQuery = it },
                placeholder = { Text("Search logs by message, component, or code") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                trailingIcon = if (logSearchQuery.isNotEmpty()) {
                    {
                        IconButton(onClick = { logSearchQuery = "" }) {
                            Icon(Icons.Filled.Close, contentDescription = "Clear log search")
                        }
                    }
                } else null,
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("diag_logs_search_input")
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                DiagnosticsLogFilterCategory.entries.forEach { cat ->
                    FilterChip(
                        selected = category == cat,
                        onClick = { onSelectCategory(cat) },
                        label = { Text(cat.label) },
                        modifier = Modifier.testTag(cat.testTag)
                    )
                }
            }
        }

        when (category) {
            DiagnosticsLogFilterCategory.OPERATIONS -> {
                if (state.operations.isEmpty()) {
                    item {
                        FriendlyEmptyState(
                            icon = Icons.Filled.Info,
                            title = "No operation logs recorded",
                            body = "Completed, partial, cancelled, and failed operations will appear here."
                        )
                    }
                } else {
                    items(state.operations, key = { "log_op_${it.id}" }) { run ->
                        OperationRunCard(run = run, onClick = { onOpenOperationDetail(run.id) })
                    }
                }
            }

            DiagnosticsLogFilterCategory.AUDIT -> {
                if (state.recentAuditRecords.isEmpty()) {
                    item {
                        FriendlyEmptyState(
                            icon = Icons.Filled.VerifiedUser,
                            title = "No local audit records yet",
                            body = "Settings changes, cleanup runs, exports, and security actions are appended to the local SHA-256 audit log."
                        )
                    }
                } else {
                    items(state.recentAuditRecords, key = { "log_audit_${it.id}" }) { rec ->
                        SentinelCard {
                            AuditRecordCompactRow(rec = rec)
                            Text(
                                text = "Target: ${rec.targetKind}:${rec.targetId}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }

            else -> {
                if (filteredLogs.isEmpty()) {
                    val emptyTitle = when (category) {
                        DiagnosticsLogFilterCategory.ERRORS,
                        DiagnosticsLogFilterCategory.ALL -> "No diagnostic errors recorded"
                        DiagnosticsLogFilterCategory.WARNINGS -> "No diagnostic warnings recorded"
                        else -> "No ${category.label.lowercase()} logs recorded"
                    }
                    item {
                        FriendlyEmptyState(
                            icon = Icons.Filled.Info,
                            title = emptyTitle,
                            body = "Structured local events, warnings, and errors appear here with private data redacted. An empty log does not mean all security checks passed."
                        )
                    }
                } else {
                    items(filteredLogs, key = { it.id }) { entry ->
                        DiagnosticLogRow(entry = entry)
                    }
                    if (state.logs.size >= state.logLimit) {
                        item {
                            OutlinedButton(
                                onClick = onLoadMore,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("diag_logs_load_more_button")
                            ) {
                                Text("Load more logs")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DiagnosticLogRow(entry: DiagnosticLogEntry) {
    val colors = LocalSentinelColors.current
    val (bg, fg) = when (entry.level) {
        DiagnosticLogLevel.ERROR -> colors.criticalBg to colors.criticalFg
        DiagnosticLogLevel.WARN -> colors.warningBg to colors.warningFg
        DiagnosticLogLevel.INFO -> colors.infoBg to colors.infoFg
        DiagnosticLogLevel.DEBUG -> colors.mutedBg to colors.mutedFg
    }
    SentinelCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            StatusPill(text = entry.level.name, backgroundColor = bg, contentColor = fg)
            Text(
                text = SentinelFormatters.formatUtcTimestamp(entry.atUtcMs),
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = "${entry.component} · ${entry.code}",
            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
            color = MaterialTheme.colorScheme.primary
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = entry.message,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface
        )
        entry.stackSummary?.let { stack ->
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = stack,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun DiagnosticsSelfTestTab(
    state: DiagnosticsUiState,
    onRunSelfTest: () -> Unit,
    onOpenOperationDetail: (String) -> Unit
) {
    val layout = LocalSentinelLayout.current

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("diag_selftest_list"),
        contentPadding = PaddingValues(
            start = layout.horizontalPadding,
            end = layout.horizontalPadding,
            top = 8.dp,
            bottom = layout.verticalPadding
        ),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            SentinelCard {
                Text(
                    text = "Verifiable Internal Self-Tests",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Runs deterministic local probes for Room storage, quarantine I/O, NIST/RFC digest vectors, magic-byte & APK structure fixtures, JSON serialization, DataStore, clock sanity, retention dry-run, and audit chain integrity. Unverified hardware modules are explicitly reported as Not tested or Unavailable.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(12.dp))
                Button(
                    onClick = onRunSelfTest,
                    enabled = !state.isRunningSelfTest,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("diag_run_selftest_button")
                ) {
                    if (state.isRunningSelfTest) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Running self-test…")
                    } else {
                        Icon(Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Run self-test")
                    }
                }
            }
        }

        val report = state.latestSelfTest
        if (report == null) {
            item {
                FriendlyEmptyState(
                    icon = Icons.Filled.Build,
                    title = "Self-test has not been run",
                    body = "No self-test result available. Tap Run self-test above to execute deterministic local checks and inspect expected vs actual results."
                )
            }
        } else {
            item {
                val (bg, fg) = selfTestStatusColors(report.derivedStatus)
                SentinelCard(
                    containerColor = bg.copy(alpha = 0.65f),
                    borderColor = fg.copy(alpha = 0.25f),
                    modifier = Modifier.testTag("diag_selftest_summary_card")
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Derived result: ${report.derivedStatus.name}",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = fg
                        )
                        Text(
                            text = "${report.totalDurationMs} ms",
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = fg
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "${report.passedCount} passed · ${report.warnCount} warn · ${report.failCount} failed · ${report.notTestedCount} not tested/unavailable",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = { onOpenOperationDetail(report.operationId) },
                        modifier = Modifier.testTag("diag_selftest_view_op_button")
                    ) {
                        Text("Inspect operation timeline")
                    }
                }
            }

            items(report.checks, key = { it.checkCode }) { check ->
                SelfTestCheckCard(check = check)
            }
        }
    }
}

@Composable
private fun SelfTestCheckCard(check: SelfTestCheckResult) {
    val (bg, fg) = selfTestStatusColors(check.status)
    SentinelCard(modifier = Modifier.testTag("diag_selftest_check_${check.checkCode.lowercase()}")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = check.title,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "${check.checkCode} · ${check.durationMs} ms" +
                        (check.testDataId?.let { " · $it" } ?: ""),
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            StatusPill(text = check.status.name.replace('_', ' '), backgroundColor = bg, contentColor = fg)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = check.details,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (!check.expectedResult.isNullOrBlank() || !check.actualResult.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(6.dp))
            check.expectedResult?.let { KeyValueLine("Expected", it) }
            check.actualResult?.let { KeyValueLine("Actual", it) }
            check.environment?.let { KeyValueLine("Environment", it, monospaceValue = true) }
            check.errorCode?.let { KeyValueLine("Error code", it, monospaceValue = true) }
        }
        check.remediationHint?.let { hint ->
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = hint,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DiagnosticsExportTab(
    state: DiagnosticsUiState,
    onUpdateOptions: ((DiagnosticExportOptions) -> DiagnosticExportOptions) -> Unit,
    onRefreshPreview: () -> Unit,
    onShare: () -> Unit
) {
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val opts = state.exportOptions
    var showReviewDialog by remember { mutableStateOf(false) }

    if (showReviewDialog) {
        val preview = state.exportPreview
        AlertDialog(
            onDismissRequest = { showReviewDialog = false },
            modifier = Modifier.testTag("diag_export_review_dialog"),
            title = { Text("Review diagnostic export before sharing") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Nothing has been shared yet. Confirm what will be included in this ${opts.format.name} bundle:",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    KeyValueLine("Format", opts.format.name, monospaceValue = true)
                    KeyValueLine(
                        "Included records",
                        "${preview?.includedOperationCount ?: 0} operation(s), ${preview?.includedLogCount ?: 0} log(s)"
                    )
                    KeyValueLine(
                        "Device model & OS",
                        if (opts.includeDeviceDetails) "Included (opt-in)" else "Redacted"
                    )
                    KeyValueLine(
                        "Original filenames",
                        if (opts.includeFilenames) "Included (opt-in)" else "Redacted"
                    )
                    KeyValueLine(
                        "Full SHA-256 hashes",
                        if (opts.includeFullHashes) "Included (opt-in)" else "Truncated / redacted"
                    )
                    Text(
                        text = "Always redacted: raw file bytes, filesystem paths, SAF URIs, full URL queries, tokens, passwords, SSID/BSSID, and MAC addresses.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showReviewDialog = false
                        onShare()
                    },
                    modifier = Modifier.testTag("diag_export_confirm_share_button")
                ) {
                    Text("Confirm & Share")
                }
            },
            dismissButton = {
                TextButton(onClick = { showReviewDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .testTag("diag_export_list"),
        contentPadding = PaddingValues(
            start = layout.horizontalPadding,
            end = layout.horizontalPadding,
            top = 8.dp,
            bottom = layout.verticalPadding
        ),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            InformationalNotice(
                text = "Exports stay strictly on-device until you confirm and share them manually. Raw file bytes, file paths, SAF URIs, full URLs/queries, credentials, tokens, SSID/BSSID, and MAC addresses are always redacted."
            )
        }

        item {
            SentinelCard {
                Text(
                    text = "Report format & range",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(modifier = Modifier.height(8.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    DiagnosticExportFormat.entries.forEach { fmt ->
                        FilterChip(
                            selected = opts.format == fmt,
                            onClick = { onUpdateOptions { it.copy(format = fmt) } },
                            label = { Text(fmt.name) },
                            modifier = Modifier.testTag("diag_export_format_${fmt.name.lowercase()}")
                        )
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    listOf(
                        24 to "24h",
                        24 * 7 to "7 days",
                        24 * 30 to "30 days",
                        null to "All"
                    ).forEach { (hours, label) ->
                        FilterChip(
                            selected = opts.timeRangeHours == hours,
                            onClick = { onUpdateOptions { it.copy(timeRangeHours = hours) } },
                            label = { Text(label) }
                        )
                    }
                }

                HorizontalDivider(modifier = Modifier.padding(vertical = 12.dp))

                Text(
                    text = "Optional opt-in fields (all OFF by default)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold
                )
                Spacer(modifier = Modifier.height(6.dp))
                ExportOptInRow(
                    title = "Include Android version & device model",
                    checked = opts.includeDeviceDetails,
                    onCheckedChange = { checked -> onUpdateOptions { it.copy(includeDeviceDetails = checked) } },
                    testTag = "diag_export_opt_device"
                )
                ExportOptInRow(
                    title = "Include original filenames",
                    checked = opts.includeFilenames,
                    onCheckedChange = { checked -> onUpdateOptions { it.copy(includeFilenames = checked) } },
                    testTag = "diag_export_opt_filenames"
                )
                ExportOptInRow(
                    title = "Include full file SHA-256 hashes",
                    checked = opts.includeFullHashes,
                    onCheckedChange = { checked -> onUpdateOptions { it.copy(includeFullHashes = checked) } },
                    testTag = "diag_export_opt_hashes"
                )
            }
        }

        item {
            SentinelCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "Redacted preview",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold
                    )
                    OutlinedButton(onClick = onRefreshPreview) {
                        Text("Refresh")
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                val preview = state.exportPreview
                if (preview == null) {
                    Text(
                        text = if (state.isBuildingExport) "Building redacted preview…" else "Tap Refresh to preview export.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    Text(
                        text = "${preview.fileName} · ${preview.includedOperationCount} op(s) · ${preview.includedLogCount} log(s)",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.primary
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 140.dp, max = 260.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(colors.subtleSurface)
                            .padding(10.dp)
                            .verticalScroll(rememberScrollState())
                    ) {
                        Text(
                            text = preview.content.take(4_000),
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.testTag("diag_export_preview_text")
                        )
                    }
                }
            }
        }

        item {
            Button(
                onClick = { showReviewDialog = true },
                enabled = !state.isBuildingExport,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("diag_export_share_button")
            ) {
                Icon(Icons.Filled.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Review & share redacted ${opts.format.name} report")
            }
        }
    }
}

@Composable
private fun ExportOptInRow(
    title: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier
                .weight(1f)
                .padding(end = 8.dp)
        )
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            modifier = Modifier.testTag(testTag)
        )
    }
}

@Composable
internal fun OperationStatusPill(status: OperationStatus) {
    val colors = LocalSentinelColors.current
    val (bg, fg, icon) = when (status) {
        OperationStatus.SUCCESS -> Triple(colors.positiveBg, colors.positiveFg, Icons.Filled.CheckCircle)
        OperationStatus.PARTIAL -> Triple(colors.warningBg, colors.warningFg, Icons.Filled.Warning)
        OperationStatus.FAILED -> Triple(colors.criticalBg, colors.criticalFg, Icons.Filled.Error)
        OperationStatus.INTERRUPTED -> Triple(colors.warningBg, colors.warningFg, Icons.Filled.Warning)
        OperationStatus.CANCELLED -> Triple(colors.mutedBg, colors.mutedFg, Icons.Filled.Info)
        OperationStatus.RUNNING, OperationStatus.PENDING -> Triple(colors.infoBg, colors.infoFg, Icons.Filled.Info)
    }
    StatusPill(
        text = status.name.lowercase().replaceFirstChar { it.uppercase() },
        backgroundColor = bg,
        contentColor = fg,
        icon = icon
    )
}

@Composable
private fun statusToneColors(tone: StatusTone): Pair<Color, Color> {
    val colors = LocalSentinelColors.current
    return when (tone) {
        StatusTone.POSITIVE -> colors.positiveBg to colors.positiveFg
        StatusTone.INFO -> colors.infoBg to colors.infoFg
        StatusTone.WARNING -> colors.warningBg to colors.warningFg
        StatusTone.CRITICAL -> colors.criticalBg to colors.criticalFg
        StatusTone.MUTED -> colors.mutedBg to colors.mutedFg
    }
}

@Composable
private fun selfTestStatusColors(status: SelfTestCheckStatus): Pair<Color, Color> {
    val colors = LocalSentinelColors.current
    return when (status) {
        SelfTestCheckStatus.PASS -> colors.positiveBg to colors.positiveFg
        SelfTestCheckStatus.WARN -> colors.warningBg to colors.warningFg
        SelfTestCheckStatus.FAIL -> colors.criticalBg to colors.criticalFg
        SelfTestCheckStatus.NOT_TESTED, SelfTestCheckStatus.UNAVAILABLE -> colors.mutedBg to colors.mutedFg
    }
}
