package com.example.sentinel.feature.dashboard

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.sentinel.core.designsystem.AdaptiveActionButtonPair
import com.example.sentinel.core.designsystem.ChartSegment
import com.example.sentinel.core.designsystem.CompactMetricGrid
import com.example.sentinel.core.designsystem.CompactUpcomingRow
import com.example.sentinel.core.designsystem.DailyActivityTrendChart
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.FriendlyVerdictPill
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.OverviewMetricTileData
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.QuickActionRow
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SegmentedDistributionBar
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.domain.entity.ActionableAlertItem
import com.example.sentinel.domain.entity.ActionableAlertTargetKind
import com.example.sentinel.domain.entity.DashboardSummary
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.engine.analytics.ActivityTrendRange
import com.example.sentinel.engine.analytics.ActivityTrendReport
import com.example.sentinel.engine.analytics.DailyActivityBucket
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict

internal enum class HomeOverviewMode {
    ATTENTION_NEEDED,
    PARTIAL_ANALYSIS,
    DEVICE_AUDIT_READY,
    FILES_CHECKED_NO_WARNINGS,
    FILE_CHECKING_READY
}

internal fun resolveHomeOverviewMode(summary: DashboardSummary): HomeOverviewMode {
    if (summary.openAlertCount > 0) return HomeOverviewMode.ATTENTION_NEEDED

    val latest = summary.latestFileAnalysis
    if (latest != null && (
            latest.status == AnalysisStatus.PARTIAL_LIMIT_HIT ||
                latest.verdict == Verdict.UNDETERMINED
            )
    ) {
        return HomeOverviewMode.PARTIAL_ANALYSIS
    }

    val deviceAuditAvailable = summary.capabilities.any {
        it.id == "device_security_audit" && it.state == CapabilityState.AVAILABLE
    }
    if (deviceAuditAvailable) return HomeOverviewMode.DEVICE_AUDIT_READY

    if (summary.analyzedFileCount > 0) return HomeOverviewMode.FILES_CHECKED_NO_WARNINGS

    return HomeOverviewMode.FILE_CHECKING_READY
}

internal fun pluralize(count: Int, singular: String, plural: String = "${singular}s"): String =
    if (count == 1) "1 $singular" else "$count $plural"

/**
 * Resolves the highest-priority actionable finding for the Home Review CTA,
 * ensuring file findings are never confused with device or link findings.
 */
internal fun resolvePrimaryActionableAlert(summary: DashboardSummary): ActionableAlertItem? {
    summary.primaryActionableFinding?.let { return it }

    // Fallback for test fixtures that construct DashboardSummary with openAlertCount > 0
    // without pre-populating unresolvedFileFindings/unresolvedDeviceFindings.
    if (summary.openAlertCount <= 0) return null

    val flaggedFile = summary.recentFileAnalyses.firstOrNull { record ->
        record.verdict == Verdict.SUSPICIOUS ||
            record.verdict == Verdict.LIKELY_MALICIOUS ||
            record.verdict == Verdict.KNOWN_MALICIOUS
    } ?: summary.latestFileAnalysis?.takeIf { record ->
        record.verdict == Verdict.SUSPICIOUS ||
            record.verdict == Verdict.LIKELY_MALICIOUS ||
            record.verdict == Verdict.KNOWN_MALICIOUS
    }
    if (flaggedFile != null) {
        val fileName = flaggedFile.sample.firstOriginalName ?: "Unnamed file"
        return ActionableAlertItem(
            id = "file_${flaggedFile.id}",
            module = SourceModule.FILE,
            title = fileName,
            detail = flaggedFile.findings.firstOrNull()?.title ?: "Flagged during file check",
            severity = Severity.MEDIUM,
            occurredAtUtcMs = flaggedFile.completedAtUtcMs ?: flaggedFile.startedAtUtcMs,
            targetKind = ActionableAlertTargetKind.FILE_ANALYSIS,
            targetId = flaggedFile.id
        )
    }

    val audit = summary.latestDeviceAudit
    if (audit != null && audit.attentionFindingCount > 0) {
        return ActionableAlertItem(
            id = "device_${audit.id}",
            module = SourceModule.DEVICE,
            title = "Device security · ${pluralize(audit.attentionFindingCount, "item")} to review",
            detail = "Review observations from your latest device security check.",
            severity = Severity.MEDIUM,
            occurredAtUtcMs = audit.completedAtUtcMs,
            targetKind = ActionableAlertTargetKind.DEVICE_AUDIT,
            targetId = audit.id
        )
    }

    return ActionableAlertItem(
        id = "activity_alerts",
        module = SourceModule.SYSTEM,
        title = "${pluralize(summary.openAlertCount, "item")} waiting in Activity",
        detail = "Open Security alerts in Activity to inspect every open item.",
        severity = Severity.MEDIUM,
        occurredAtUtcMs = 0L,
        targetKind = ActionableAlertTargetKind.ACTIVITY_ALERTS,
        targetId = null
    )
}

@Composable
fun DashboardScreen(
    viewModel: DashboardViewModel,
    onOpenAnalyze: () -> Unit,
    onOpenProtect: () -> Unit = {},
    onOpenDeviceAudit: () -> Unit = onOpenProtect,
    onOpenLinkCheck: () -> Unit = onOpenAnalyze,
    onOpenNetwork: () -> Unit = onOpenProtect,
    onOpenActivity: () -> Unit = {},
    onOpenActivityForDate: (String) -> Unit = { onOpenActivity() },
    onOpenAnalysisDetail: (String) -> Unit,
    onReviewAlert: (ActionableAlertItem) -> Unit = { alert ->
        when (alert.targetKind) {
            ActionableAlertTargetKind.FILE_ANALYSIS -> alert.targetId?.let(onOpenAnalysisDetail) ?: onOpenActivity()
            ActionableAlertTargetKind.DEVICE_AUDIT -> onOpenDeviceAudit()
            ActionableAlertTargetKind.URL_SCAN -> onOpenLinkCheck()
            ActionableAlertTargetKind.NETWORK_POLICY -> onOpenNetwork()
            ActionableAlertTargetKind.ACTIVITY_ALERTS -> onOpenActivity()
        }
    },
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()

    if (state.isLoading || state.summary == null) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            CircularProgressIndicator()
        }
        return
    }

    DashboardContent(
        summary = state.summary!!,
        selectedTrendRange = state.selectedTrendRange,
        activityTrend = state.activityTrend,
        trendErrorMessage = state.trendErrorMessage,
        selectedTrendDayIso = state.selectedTrendDayIso,
        onSelectTrendRange = viewModel::selectTrendRange,
        onSelectTrendDay = { bucket -> viewModel.selectTrendDay(bucket.localDateIso) },
        onOpenActivityForDate = onOpenActivityForDate,
        onOpenAnalyze = onOpenAnalyze,
        onOpenProtect = onOpenProtect,
        onOpenDeviceAudit = onOpenDeviceAudit,
        onOpenLinkCheck = onOpenLinkCheck,
        onOpenNetwork = onOpenNetwork,
        onOpenActivity = onOpenActivity,
        onOpenAnalysisDetail = onOpenAnalysisDetail,
        onReviewAlert = onReviewAlert,
        modifier = modifier
    )
}

@Composable
internal fun DashboardContent(
    summary: DashboardSummary,
    onOpenAnalyze: () -> Unit,
    onOpenProtect: () -> Unit,
    onOpenActivity: () -> Unit,
    onOpenAnalysisDetail: (String) -> Unit,
    modifier: Modifier = Modifier,
    selectedTrendRange: ActivityTrendRange = ActivityTrendRange.SEVEN_DAYS,
    activityTrend: ActivityTrendReport? = null,
    trendErrorMessage: String? = null,
    selectedTrendDayIso: String? = null,
    onSelectTrendRange: (ActivityTrendRange) -> Unit = {},
    onSelectTrendDay: (DailyActivityBucket) -> Unit = {},
    onOpenActivityForDate: (String) -> Unit = { onOpenActivity() },
    onOpenDeviceAudit: () -> Unit = onOpenProtect,
    onOpenLinkCheck: () -> Unit = onOpenAnalyze,
    onOpenNetwork: () -> Unit = onOpenProtect,
    onReviewAlert: (ActionableAlertItem) -> Unit = { alert ->
        when (alert.targetKind) {
            ActionableAlertTargetKind.FILE_ANALYSIS -> alert.targetId?.let(onOpenAnalysisDetail) ?: onOpenActivity()
            ActionableAlertTargetKind.DEVICE_AUDIT -> onOpenDeviceAudit()
            ActionableAlertTargetKind.URL_SCAN -> onOpenLinkCheck()
            ActionableAlertTargetKind.NETWORK_POLICY -> onOpenNetwork()
            ActionableAlertTargetKind.ACTIVITY_ALERTS -> onOpenActivity()
        }
    }
) {
    val layout = LocalSentinelLayout.current
    val mode = remember(summary) { resolveHomeOverviewMode(summary) }
    val primaryAlert = remember(summary) { resolvePrimaryActionableAlert(summary) }
    val deviceAvailable = remember(summary.capabilities) {
        summary.capabilities.any { it.id == "device_security_audit" && it.state == CapabilityState.AVAILABLE }
    }
    val linkAvailable = remember(summary.capabilities) {
        summary.capabilities.any { it.id == "phishlens_module" && it.state == CapabilityState.AVAILABLE }
    }
    val networkState = remember(summary.capabilities) {
        summary.capabilities.firstOrNull { it.id == "netwatch_dns_vpn" }?.state
            ?: CapabilityState.UNAVAILABLE
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("home_screen"),
        contentPadding = layout.screenPadding,
        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
    ) {
        // 1. Clean Header (Full width across all form factors)
        item {
            PageHeader(
                title = stringResource(R.string.home_brand_title),
                subtitle = stringResource(R.string.home_tagline),
                leadingIcon = Icons.Filled.Shield
            )
        }

        if (layout.useTwoColumnContent) {
            // Expanded tablet / large display canonical 2-column layout
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(20.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Column(
                        modifier = Modifier.weight(1.05f),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        PrimarySecurityCard(
                            mode = mode,
                            summary = summary,
                            primaryAlert = primaryAlert,
                            onCheckFile = onOpenAnalyze,
                            onReviewPrimaryAlert = {
                                if (primaryAlert != null) onReviewAlert(primaryAlert) else onOpenActivity()
                            },
                            onOpenDeviceAudit = onOpenDeviceAudit,
                            onOpenLatest = {
                                summary.latestFileAnalysis?.let { onOpenAnalysisDetail(it.id) }
                            }
                        )
                        CompactSecurityOverviewCard(summary = summary)
                        MoreProtectionSection(
                            deviceAvailable = deviceAvailable,
                            linkAvailable = linkAvailable,
                            networkState = networkState,
                            onOpenDeviceAudit = onOpenDeviceAudit,
                            onOpenLinkCheck = onOpenLinkCheck,
                            onOpenNetwork = onOpenNetwork
                        )
                    }

                    Column(
                        modifier = Modifier.weight(0.95f),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        if (activityTrend != null || trendErrorMessage != null) {
                            HomeActivityTrendCard(
                                selectedRange = selectedTrendRange,
                                report = activityTrend,
                                errorMessage = trendErrorMessage,
                                selectedDayIso = selectedTrendDayIso,
                                onSelectRange = onSelectTrendRange,
                                onSelectDay = onSelectTrendDay,
                                onOpenActivityForDate = onOpenActivityForDate
                            )
                        }
                        SectionHeading(
                            title = stringResource(R.string.home_recent_activity_title),
                            trailing = if (summary.recentFileAnalyses.isNotEmpty()) {
                                {
                                    TextButton(onClick = onOpenActivity) {
                                        Text("View all")
                                    }
                                }
                            } else {
                                null
                            }
                        )
                        if (summary.recentFileAnalyses.isEmpty()) {
                            FriendlyEmptyState(
                                icon = Icons.AutoMirrored.Filled.InsertDriveFile,
                                title = stringResource(R.string.home_recent_empty_title),
                                body = stringResource(R.string.home_recent_empty_body)
                            )
                        } else {
                            summary.recentFileAnalyses.forEachIndexed { index, record ->
                                RecentFileActivityRow(
                                    record = record,
                                    onClick = { onOpenAnalysisDetail(record.id) },
                                    modifier = if (index == 0) {
                                        Modifier.testTag("home_latest_analysis_card")
                                    } else {
                                        Modifier
                                    }
                                )
                            }
                        }
                    }
                }
            }
        } else {
            // Compact & Medium single-column responsive layout
            item {
                PrimarySecurityCard(
                    mode = mode,
                    summary = summary,
                    primaryAlert = primaryAlert,
                    onCheckFile = onOpenAnalyze,
                    onReviewPrimaryAlert = {
                        if (primaryAlert != null) onReviewAlert(primaryAlert) else onOpenActivity()
                    },
                    onOpenDeviceAudit = onOpenDeviceAudit,
                    onOpenLatest = {
                        summary.latestFileAnalysis?.let { onOpenAnalysisDetail(it.id) }
                    }
                )
            }

            item {
                CompactSecurityOverviewCard(summary = summary)
            }

            if (activityTrend != null || trendErrorMessage != null) {
                item {
                    HomeActivityTrendCard(
                        selectedRange = selectedTrendRange,
                        report = activityTrend,
                        errorMessage = trendErrorMessage,
                        selectedDayIso = selectedTrendDayIso,
                        onSelectRange = onSelectTrendRange,
                        onSelectDay = onSelectTrendDay,
                        onOpenActivityForDate = onOpenActivityForDate
                    )
                }
            }

            item {
                SectionHeading(
                    title = stringResource(R.string.home_recent_activity_title),
                    trailing = if (summary.recentFileAnalyses.isNotEmpty()) {
                        {
                            TextButton(onClick = onOpenActivity) {
                                Text("View all")
                            }
                        }
                    } else {
                        null
                    }
                )
            }

            if (summary.recentFileAnalyses.isEmpty()) {
                item {
                    FriendlyEmptyState(
                        icon = Icons.AutoMirrored.Filled.InsertDriveFile,
                        title = stringResource(R.string.home_recent_empty_title),
                        body = stringResource(R.string.home_recent_empty_body)
                    )
                }
            } else {
                itemsIndexed(
                    items = summary.recentFileAnalyses,
                    key = { _, item -> item.id }
                ) { index, record ->
                    RecentFileActivityRow(
                        record = record,
                        onClick = { onOpenAnalysisDetail(record.id) },
                        modifier = if (index == 0) {
                            Modifier.testTag("home_latest_analysis_card")
                        } else {
                            Modifier
                        }
                    )
                }
            }

            item {
                MoreProtectionSection(
                    deviceAvailable = deviceAvailable,
                    linkAvailable = linkAvailable,
                    networkState = networkState,
                    onOpenDeviceAudit = onOpenDeviceAudit,
                    onOpenLinkCheck = onOpenLinkCheck,
                    onOpenNetwork = onOpenNetwork
                )
            }
        }
    }
}

@Composable
private fun CompactSecurityOverviewCard(summary: DashboardSummary) {
    val colors = LocalSentinelColors.current

    val coreModuleIds = setOf(
        "filesleuth_basic",
        "device_security_audit",
        "phishlens_module",
        "netwatch_dns_vpn"
    )
    val trackedCaps = remember(summary.capabilities) {
        val core = summary.capabilities.filter { it.id in coreModuleIds }
        if (core.isNotEmpty()) core else summary.capabilities
    }
    val readyCaps = trackedCaps.count { it.state == CapabilityState.AVAILABLE }
    val partialCaps = trackedCaps.count { it.state == CapabilityState.CONDITIONAL }
    val unavailableCaps = trackedCaps.count {
        it.state == CapabilityState.UNAVAILABLE || it.state == CapabilityState.UNOBSERVABLE
    }

    val tiles = listOf(
        OverviewMetricTileData(
            label = "Files checked",
            value = summary.analyzedFileCount.toString(),
            supportingText = if (summary.unresolvedFileFindings.isEmpty()) {
                "No file warnings"
            } else {
                "${pluralize(summary.unresolvedFileFindings.size, "file")} flagged"
            },
            accentColor = MaterialTheme.colorScheme.primary,
            containerColor = colors.subtleSurface,
            testTag = "home_metric_files"
        ),
        OverviewMetricTileData(
            label = "Device checks",
            value = summary.deviceAuditCount.toString(),
            supportingText = summary.latestDeviceAudit?.let {
                "${it.appsReviewedCount} visible apps"
            } ?: "Not run yet",
            accentColor = MaterialTheme.colorScheme.primary,
            containerColor = colors.subtleSurface,
            testTag = "home_metric_device_checks"
        ),
        OverviewMetricTileData(
            label = "Needs review",
            value = summary.openAlertCount.toString(),
            supportingText = if (summary.openAlertCount == 0) {
                "All clear"
            } else {
                val parts = buildList {
                    if (summary.unresolvedFileFindings.isNotEmpty()) {
                        add("${summary.unresolvedFileFindings.size} file")
                    }
                    if (summary.unresolvedDeviceFindings.isNotEmpty()) {
                        add("${summary.unresolvedDeviceFindings.size} device")
                    }
                    if (summary.unresolvedLinkFindings.isNotEmpty()) {
                        add("${summary.unresolvedLinkFindings.size} link")
                    }
                }
                if (parts.isNotEmpty()) parts.joinToString(" · ") else "Open findings"
            },
            accentColor = if (summary.openAlertCount > 0) colors.warningFg else colors.positiveFg,
            containerColor = if (summary.openAlertCount > 0) colors.warningBg.copy(alpha = 0.65f) else colors.positiveBg.copy(alpha = 0.65f),
            testTag = "home_metric_findings"
        ),
        OverviewMetricTileData(
            label = "Capabilities",
            value = if (trackedCaps.isEmpty()) "—" else "$readyCaps/${trackedCaps.size}",
            supportingText = if (partialCaps > 0) "$partialCaps needs device test" else "Ready on device",
            accentColor = MaterialTheme.colorScheme.onSurface,
            containerColor = colors.subtleSurface,
            testTag = "home_metric_capabilities"
        )
    )

    SentinelCard(modifier = Modifier.testTag("home_overview_card")) {
        Text(
            text = "Security overview",
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(10.dp))
        CompactMetricGrid(tiles = tiles)

        if (trackedCaps.isNotEmpty()) {
            Spacer(modifier = Modifier.height(12.dp))
            SegmentedDistributionBar(
                segments = listOf(
                    ChartSegment("Ready", readyCaps, colors.positiveFg),
                    ChartSegment("Device testing", partialCaps, colors.warningFg),
                    ChartSegment("Unavailable", unavailableCaps, colors.mutedFg)
                ),
                emptyMessage = "Capability details unavailable.",
                barTestTag = "home_capabilities_bar"
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HomeActivityTrendCard(
    selectedRange: ActivityTrendRange,
    report: ActivityTrendReport?,
    errorMessage: String?,
    selectedDayIso: String?,
    onSelectRange: (ActivityTrendRange) -> Unit,
    onSelectDay: (DailyActivityBucket) -> Unit,
    onOpenActivityForDate: (String) -> Unit
) {
    val colors = LocalSentinelColors.current
    val selectedBucket = remember(report, selectedDayIso) {
        report?.buckets?.firstOrNull { it.localDateIso == selectedDayIso }
    }

    SentinelCard(modifier = Modifier.testTag("home_activity_trend_card")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = "Your activity",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = when {
                        errorMessage != null -> "Activity trend unavailable"
                        report == null -> "Loading local check history…"
                        report.isEmpty -> "No checks in the last ${selectedRange.label}"
                        else -> "${pluralize(report.totalChecks, "check")} in the last ${selectedRange.label}" +
                            if (report.totalAlerts > 0) " · ${pluralize(report.totalAlerts, "alert")}" else ""
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                ActivityTrendRange.entries.forEach { range ->
                    FilterChip(
                        selected = selectedRange == range,
                        onClick = { onSelectRange(range) },
                        label = { Text(range.label) },
                        modifier = Modifier.testTag(range.testTag)
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        when {
            errorMessage != null -> {
                InformationalNotice(text = errorMessage)
            }
            report == null -> {
                Text(
                    text = "Loading activity counts…",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            report.isEmpty -> {
                Text(
                    text = "No file checks, link checks, or device audits were recorded in the last ${selectedRange.label}. Run a check to see your daily activity here.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("home_activity_trend_empty")
                )
            }
            else -> {
                DailyActivityTrendChart(
                    buckets = report.buckets,
                    selectedDayIso = selectedDayIso,
                    onSelectDay = onSelectDay
                )

                if (selectedBucket != null) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(colors.subtleSurface)
                            .padding(horizontal = 12.dp, vertical = 10.dp)
                            .testTag("home_trend_selected_day_panel")
                    ) {
                        Text(
                            text = selectedBucket.fullDateLabel,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        val parts = buildList {
                            add("${pluralize(selectedBucket.fileChecks, "file")}")
                            add("${pluralize(selectedBucket.linkChecks, "link")}")
                            add("${pluralize(selectedBucket.deviceAudits, "device check")}")
                            if (selectedBucket.securityAlerts > 0) {
                                add("${pluralize(selectedBucket.securityAlerts, "alert")}")
                            }
                        }
                        Text(
                            text = parts.joinToString(" · "),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = { onOpenActivityForDate(selectedBucket.localDateIso) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("home_trend_open_activity_button")
                        ) {
                            Text("View ${selectedBucket.fullDateLabel} in Activity")
                        }
                    }
                } else {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Tap any day bar to inspect counts or open Activity for that date.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }

                report.partialRetentionNotice?.let { notice ->
                    Spacer(modifier = Modifier.height(8.dp))
                    InformationalNotice(text = notice)
                }
            }
        }
    }
}

@Composable
private fun MoreProtectionSection(
    deviceAvailable: Boolean,
    linkAvailable: Boolean,
    networkState: CapabilityState,
    onOpenDeviceAudit: () -> Unit,
    onOpenLinkCheck: () -> Unit,
    onOpenNetwork: () -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.home_more_protection_title))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            if (deviceAvailable) {
                QuickActionRow(
                    icon = Icons.Filled.PhoneAndroid,
                    title = stringResource(R.string.feature_device_security),
                    description = stringResource(R.string.feature_device_security_desc),
                    badge = stringResource(R.string.status_ready),
                    onClick = onOpenDeviceAudit
                )
            } else {
                CompactUpcomingRow(
                    icon = Icons.Filled.PhoneAndroid,
                    title = stringResource(R.string.feature_device_security),
                    description = stringResource(R.string.feature_device_security_desc),
                    statusLabel = stringResource(R.string.status_coming_later)
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            if (linkAvailable) {
                QuickActionRow(
                    icon = Icons.Filled.Link,
                    title = stringResource(R.string.feature_link_checker),
                    description = stringResource(R.string.feature_link_checker_desc),
                    badge = stringResource(R.string.status_ready),
                    onClick = onOpenLinkCheck
                )
            } else {
                CompactUpcomingRow(
                    icon = Icons.Filled.Link,
                    title = stringResource(R.string.feature_link_checker),
                    description = stringResource(R.string.feature_link_checker_desc),
                    statusLabel = stringResource(R.string.status_coming_later)
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

            when (networkState) {
                CapabilityState.AVAILABLE -> {
                    QuickActionRow(
                        icon = Icons.Filled.Language,
                        title = stringResource(R.string.feature_network_protection),
                        description = stringResource(R.string.feature_network_protection_desc),
                        badge = stringResource(R.string.status_ready),
                        onClick = onOpenNetwork
                    )
                }
                CapabilityState.CONDITIONAL -> {
                    QuickActionRow(
                        icon = Icons.Filled.Language,
                        title = stringResource(R.string.feature_network_protection),
                        description = "Network overview & security DNS policy ready; live VPN needs device testing.",
                        badge = "Device testing",
                        onClick = onOpenNetwork
                    )
                }
                else -> {
                    CompactUpcomingRow(
                        icon = Icons.Filled.Language,
                        title = stringResource(R.string.feature_network_protection),
                        description = stringResource(R.string.feature_network_protection_desc),
                        statusLabel = stringResource(R.string.status_coming_later)
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PrimarySecurityCard(
    mode: HomeOverviewMode,
    summary: DashboardSummary,
    primaryAlert: ActionableAlertItem?,
    onCheckFile: () -> Unit,
    onReviewPrimaryAlert: () -> Unit,
    onOpenDeviceAudit: () -> Unit,
    onOpenLatest: () -> Unit
) {
    val colors = LocalSentinelColors.current

    val (containerColor, borderColor, iconBg, iconTint, iconVector) = when (mode) {
        HomeOverviewMode.ATTENTION_NEEDED -> Quintuple(
            colors.warningBg,
            colors.warningFg.copy(alpha = 0.25f),
            colors.warningFg.copy(alpha = 0.14f),
            colors.warningFg,
            Icons.Filled.Warning
        )
        HomeOverviewMode.PARTIAL_ANALYSIS -> Quintuple(
            MaterialTheme.colorScheme.surface,
            colors.warningFg.copy(alpha = 0.30f),
            colors.warningBg,
            colors.warningFg,
            Icons.Filled.Info
        )
        HomeOverviewMode.DEVICE_AUDIT_READY -> Quintuple(
            MaterialTheme.colorScheme.surface,
            MaterialTheme.colorScheme.outlineVariant,
            colors.positiveBg,
            colors.positiveFg,
            Icons.Filled.Shield
        )
        HomeOverviewMode.FILES_CHECKED_NO_WARNINGS -> Quintuple(
            MaterialTheme.colorScheme.surface,
            MaterialTheme.colorScheme.outlineVariant,
            colors.positiveBg,
            colors.positiveFg,
            Icons.Filled.CheckCircle
        )
        HomeOverviewMode.FILE_CHECKING_READY -> Quintuple(
            MaterialTheme.colorScheme.surface,
            MaterialTheme.colorScheme.outlineVariant,
            MaterialTheme.colorScheme.primaryContainer,
            MaterialTheme.colorScheme.primary,
            Icons.Filled.Description
        )
    }

    val title = when (mode) {
        HomeOverviewMode.ATTENTION_NEEDED -> stringResource(R.string.home_status_attention_title)
        HomeOverviewMode.PARTIAL_ANALYSIS -> stringResource(R.string.home_partial_title)
        HomeOverviewMode.DEVICE_AUDIT_READY -> stringResource(R.string.home_device_audit_ready_title)
        HomeOverviewMode.FILES_CHECKED_NO_WARNINGS, HomeOverviewMode.FILE_CHECKING_READY ->
            stringResource(R.string.home_ready_title)
    }

    val latestAudit = summary.latestDeviceAudit

    val statusText = when (mode) {
        HomeOverviewMode.ATTENTION_NEEDED -> "${pluralize(summary.openAlertCount, "item")} to review"
        HomeOverviewMode.PARTIAL_ANALYSIS -> "Partial check"
        HomeOverviewMode.DEVICE_AUDIT_READY -> if (latestAudit != null) {
            "Checked ${SentinelCopy.friendlyDate(latestAudit.completedAtUtcMs)} · ${pluralize(latestAudit.appsReviewedCount, "app")}"
        } else {
            stringResource(R.string.home_ready_status)
        }
        HomeOverviewMode.FILES_CHECKED_NO_WARNINGS ->
            "${pluralize(summary.analyzedFileCount, "file")} checked · ${stringResource(R.string.home_ready_status)}"
        HomeOverviewMode.FILE_CHECKING_READY -> stringResource(R.string.home_ready_status)
    }

    val (pillBg, pillFg) = when (mode) {
        HomeOverviewMode.ATTENTION_NEEDED -> colors.warningFg.copy(alpha = 0.14f) to colors.warningFg
        HomeOverviewMode.PARTIAL_ANALYSIS -> colors.warningBg to colors.warningFg
        HomeOverviewMode.DEVICE_AUDIT_READY,
        HomeOverviewMode.FILES_CHECKED_NO_WARNINGS,
        HomeOverviewMode.FILE_CHECKING_READY -> colors.positiveBg to colors.positiveFg
    }

    val bodyText = when (mode) {
        HomeOverviewMode.ATTENTION_NEEDED -> buildAttentionBodyText(summary, primaryAlert)
        HomeOverviewMode.PARTIAL_ANALYSIS -> stringResource(R.string.home_partial_body)
        HomeOverviewMode.DEVICE_AUDIT_READY -> if (latestAudit != null) {
            if (latestAudit.attentionFindingCount > 0) {
                "${pluralize(latestAudit.attentionFindingCount, "device observation")} to review from your last check. You can review your apps or inspect a file privately offline."
            } else {
                "Your last device check reviewed ${pluralize(latestAudit.appsReviewedCount, "visible app")} with no urgent issues found."
            }
        } else {
            stringResource(R.string.home_device_audit_ready_body)
        }
        HomeOverviewMode.FILES_CHECKED_NO_WARNINGS -> stringResource(R.string.home_checked_clean_body)
        HomeOverviewMode.FILE_CHECKING_READY -> stringResource(R.string.home_ready_body)
    }

    SentinelCard(
        containerColor = containerColor,
        borderColor = borderColor,
        modifier = Modifier.testTag("home_primary_card")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(44.dp)
                    .clip(CircleShape)
                    .background(iconBg),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = iconVector,
                    contentDescription = null,
                    tint = iconTint,
                    modifier = Modifier.size(22.dp)
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleLarge,
                    color = if (mode == HomeOverviewMode.ATTENTION_NEEDED) {
                        colors.warningFg
                    } else {
                        MaterialTheme.colorScheme.onSurface
                    }
                )
                Spacer(modifier = Modifier.height(4.dp))
                StatusPill(
                    text = statusText,
                    backgroundColor = pillBg,
                    contentColor = pillFg
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        Text(
            text = bodyText,
            style = MaterialTheme.typography.bodyMedium,
            color = if (mode == HomeOverviewMode.ATTENTION_NEEDED) {
                MaterialTheme.colorScheme.onSurface
            } else {
                MaterialTheme.colorScheme.onSurfaceVariant
            }
        )

        if (mode == HomeOverviewMode.ATTENTION_NEEDED) {
            val hasModuleBreakdown = summary.unresolvedFileFindings.isNotEmpty() ||
                summary.unresolvedDeviceFindings.isNotEmpty() ||
                summary.unresolvedLinkFindings.isNotEmpty()

            if (hasModuleBreakdown) {
                Spacer(modifier = Modifier.height(10.dp))
                FlowRow(
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("home_alert_breakdown"),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (summary.unresolvedFileFindings.isNotEmpty()) {
                        StatusPill(
                            text = "File: ${pluralize(summary.unresolvedFileFindings.size, "finding")}",
                            backgroundColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                            contentColor = colors.warningFg
                        )
                    }
                    if (summary.unresolvedDeviceFindings.isNotEmpty()) {
                        StatusPill(
                            text = "Device: ${pluralize(summary.unresolvedDeviceFindings.size, "check")} to review",
                            backgroundColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                            contentColor = colors.warningFg
                        )
                    }
                    if (summary.unresolvedLinkFindings.isNotEmpty()) {
                        StatusPill(
                            text = "Link: ${pluralize(summary.unresolvedLinkFindings.size, "finding")}",
                            backgroundColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                            contentColor = colors.warningFg
                        )
                    }
                }
            }

            if (primaryAlert != null) {
                Spacer(modifier = Modifier.height(10.dp))
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.78f))
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                        .testTag("home_primary_alert_target")
                ) {
                    Text(
                        text = when (primaryAlert.targetKind) {
                            ActionableAlertTargetKind.FILE_ANALYSIS -> "Flagged file"
                            ActionableAlertTargetKind.DEVICE_AUDIT -> "Device security check"
                            ActionableAlertTargetKind.URL_SCAN -> "Flagged link"
                            ActionableAlertTargetKind.NETWORK_POLICY -> "Network policy"
                            ActionableAlertTargetKind.ACTIVITY_ALERTS -> "Needs review"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.warningFg
                    )
                    Text(
                        text = primaryAlert.title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        text = primaryAlert.detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))

        when (mode) {
            HomeOverviewMode.ATTENTION_NEEDED -> {
                val reviewLabel = when (primaryAlert?.targetKind) {
                    ActionableAlertTargetKind.FILE_ANALYSIS -> "Review file"
                    ActionableAlertTargetKind.DEVICE_AUDIT -> "Review device"
                    ActionableAlertTargetKind.URL_SCAN -> "Review link"
                    else -> stringResource(R.string.home_action_review)
                }
                AdaptiveActionButtonPair(
                    primaryLabel = reviewLabel,
                    onPrimaryClick = onReviewPrimaryAlert,
                    secondaryLabel = stringResource(R.string.home_action_check_file),
                    onSecondaryClick = onCheckFile,
                    primaryTestTag = "home_review_alert_cta",
                    secondaryTestTag = "home_analyze_cta"
                )
            }
            HomeOverviewMode.PARTIAL_ANALYSIS -> {
                AdaptiveActionButtonPair(
                    primaryLabel = stringResource(R.string.home_action_check_file),
                    onPrimaryClick = onCheckFile,
                    secondaryLabel = "View result",
                    onSecondaryClick = onOpenLatest,
                    primaryTestTag = "home_analyze_cta"
                )
            }
            HomeOverviewMode.DEVICE_AUDIT_READY -> {
                AdaptiveActionButtonPair(
                    primaryLabel = stringResource(R.string.home_action_review_device),
                    onPrimaryClick = onOpenDeviceAudit,
                    secondaryLabel = stringResource(R.string.home_action_check_file),
                    onSecondaryClick = onCheckFile,
                    primaryTestTag = "home_review_device_cta",
                    secondaryTestTag = "home_analyze_cta"
                )
            }
            HomeOverviewMode.FILES_CHECKED_NO_WARNINGS, HomeOverviewMode.FILE_CHECKING_READY -> {
                Button(
                    onClick = onCheckFile,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("home_analyze_cta")
                ) {
                    Text(stringResource(R.string.home_action_check_file))
                }
            }
        }
    }
}

private fun buildAttentionBodyText(
    summary: DashboardSummary,
    primaryAlert: ActionableAlertItem?
): String {
    val fileCount = summary.unresolvedFileFindings.size
    val deviceCount = summary.unresolvedDeviceFindings.size
    val linkCount = summary.unresolvedLinkFindings.size

    return when {
        fileCount > 0 && deviceCount == 0 && linkCount == 0 -> {
            if (fileCount == 1) {
                "1 checked file needs a closer look before you open or share it. Your other clean checks are unaffected."
            } else {
                "$fileCount checked files need a closer look before you open or share them."
            }
        }
        deviceCount > 0 && fileCount == 0 && linkCount == 0 -> {
            "Your latest device security check recorded observations to review. Your recent file checks have no warnings."
        }
        linkCount > 0 && fileCount == 0 && deviceCount == 0 -> {
            if (linkCount == 1) {
                "1 checked link showed suspicious traits. Review it before visiting."
            } else {
                "$linkCount checked links showed suspicious traits. Review them before visiting."
            }
        }
        primaryAlert != null -> {
            "Sentinel found items to review across your checks. Start with the highlighted item below."
        }
        else -> {
            "One or more security checks need a closer look."
        }
    }
}

@Composable
private fun RecentFileActivityRow(
    record: FileAnalysisRecord,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    SentinelCard(
        onClick = onClick,
        modifier = modifier
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.InsertDriveFile,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = record.sample.firstOriginalName ?: "Unnamed file",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "${SentinelCopy.layeredFileTypeTitle(record.effectiveLayeredClassification())} · ${
                        SentinelCopy.friendlyDate(record.completedAtUtcMs ?: record.startedAtUtcMs)
                    }",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        FriendlyVerdictPill(verdict = record.verdict)
    }
}

private data class Quintuple<A, B, C, D, E>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D,
    val fifth: E
)
