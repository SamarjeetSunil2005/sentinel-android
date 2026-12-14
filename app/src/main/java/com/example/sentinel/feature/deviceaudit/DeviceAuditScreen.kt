package com.example.sentinel.feature.deviceaudit

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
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
import com.example.sentinel.core.designsystem.ChartSegment
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.HorizontalBarItem
import com.example.sentinel.core.designsystem.HorizontalCountBarList
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalAppIconLoader
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SegmentedDistributionBar
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.device.AppSnapshot
import com.example.sentinel.engine.device.DeviceAuditComparisonStatus
import com.example.sentinel.engine.device.DeviceAuditComparisonSummary
import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.device.DeviceAuditSummary
import com.example.sentinel.engine.device.DevicePostureCheck
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.device.PermissionCategory
import com.example.sentinel.engine.device.PermissionChangeDirection
import com.example.sentinel.engine.device.PostureCheckState
import com.example.sentinel.engine.device.SpecialAccessState
import com.example.sentinel.engine.device.SpecialAccessType
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.Severity

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceAuditScreen(
    viewModel: DeviceAuditViewModel,
    onOpenAppDetail: (auditId: String, packageName: String) -> Unit,
    onNavigateBack: (() -> Unit)? = null,
    onAddToCase: ((DeviceAuditRecord) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current

    var searchQuery by remember { mutableStateOf("") }
    var selectedFilter by remember { mutableStateOf(DeviceAppFilter.ALL) }
    var restrictedExpanded by remember { mutableStateOf(false) }
    var showAllFindings by remember { mutableStateOf(false) }
    var showAllApps by remember { mutableStateOf(false) }
    var breakdownsExpanded by remember { mutableStateOf(false) }
    var postureExpanded by remember { mutableStateOf(false) }

    val audit = state.activeAudit
    val filteredApps = remember(audit, searchQuery, selectedFilter) {
        val list = audit?.apps.orEmpty()
        list.filter { app ->
            val matchesQuery = searchQuery.isBlank() ||
                app.appName.contains(searchQuery, ignoreCase = true) ||
                app.packageName.contains(searchQuery, ignoreCase = true)
            val matchesFilter = when (selectedFilter) {
                DeviceAppFilter.ALL -> true
                DeviceAppFilter.USER_ONLY -> !app.isSystemApp
                DeviceAppFilter.SPECIAL_ACCESS -> app.grantedSpecialAccessTypes.isNotEmpty()
                DeviceAppFilter.SENSITIVE_PERMS -> app.grantedSensitiveCategories.isNotEmpty()
            }
            matchesQuery && matchesFilter
        }
    }

    val content: @Composable (Modifier) -> Unit = { innerModifier ->
        LazyColumn(
            modifier = innerModifier
                .fillMaxSize()
                .testTag("device_audit_screen"),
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
                        title = stringResource(R.string.device_audit_title),
                        subtitle = stringResource(R.string.device_audit_subtitle),
                        leadingIcon = Icons.Filled.PhoneAndroid
                    )
                }
            }

            // Status / Error Banner
            state.errorMessage?.let { msg ->
                item {
                    SentinelCard(
                        containerColor = colors.criticalBg,
                        borderColor = colors.criticalFg.copy(alpha = 0.25f)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.criticalFg,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = viewModel::dismissBanner) {
                                Icon(
                                    imageVector = Icons.Filled.Close,
                                    contentDescription = "Dismiss error",
                                    tint = colors.criticalFg
                                )
                            }
                        }
                    }
                }
            }

            state.statusMessage?.let { msg ->
                item {
                    SentinelCard(
                        containerColor = colors.positiveBg,
                        borderColor = colors.positiveFg.copy(alpha = 0.25f)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = msg,
                                style = MaterialTheme.typography.bodyMedium,
                                color = colors.positiveFg,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(onClick = viewModel::dismissBanner) {
                                Icon(
                                    imageVector = Icons.Filled.Close,
                                    contentDescription = "Dismiss message",
                                    tint = colors.positiveFg
                                )
                            }
                        }
                    }
                }
            }

            // Primary Action & Overview Card
            item {
                DeviceAuditHeroCard(
                    audit = audit,
                    isRunning = state.isRunning,
                    onRunAudit = viewModel::runAudit
                )
            }

            // Audit History Selector (when > 1 audit saved)
            if (state.history.size > 1) {
                item {
                    AuditHistoryStrip(
                        history = state.history,
                        activeAuditId = audit?.id,
                        onSelectAudit = { id ->
                            val latestId = state.history.firstOrNull()?.id
                            viewModel.selectAudit(if (id == latestId) null else id)
                        }
                    )
                }
            }

            if (audit == null) {
                item {
                    FriendlyEmptyState(
                        icon = Icons.Filled.Shield,
                        title = "No device check yet",
                        body = "Tap \"Check my device\" above to review visible apps, permissions, special access, and basic Android security settings privately on your phone."
                    )
                }
            } else {
                // Comparison with previous audit (V2)
                state.comparison?.let { comparison ->
                    item {
                        DeviceAuditComparisonCard(
                            comparison = comparison,
                            currentAuditId = audit.id,
                            onOpenAppDetail = onOpenAppDetail
                        )
                    }
                }

                // Findings requiring attention (show top 3 first with progressive expansion)
                val actionableFindings = audit.findings.filter { it.severity != Severity.INFO }
                if (actionableFindings.isNotEmpty()) {
                    val displayedFindings = if (showAllFindings) actionableFindings else actionableFindings.take(3)
                    item {
                        SectionHeading(title = "Items to review (${actionableFindings.size})")
                    }
                    items(displayedFindings, key = { "finding_${it.id}" }) { finding ->
                        DeviceFindingCard(finding = finding)
                    }
                    if (actionableFindings.size > 3) {
                        item {
                            androidx.compose.material3.OutlinedButton(
                                onClick = { showAllFindings = !showAllFindings },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("device_show_all_findings_button")
                            ) {
                                Text(
                                    if (showAllFindings) {
                                        "Show top 3 items"
                                    } else {
                                        "View all ${actionableFindings.size} items to review"
                                    }
                                )
                            }
                        }
                    }
                }

                // Progressive disclosure: Permissions, Special Access & Visual Charts
                item {
                    ExpandableDetailsSection(
                        title = "Permissions, special access & charts",
                        subtitle = "${audit.specialAccessAppsCount} app(s) with special access · breakdown by permission category",
                        expanded = breakdownsExpanded,
                        onToggle = { breakdownsExpanded = !breakdownsExpanded },
                        toggleTestTag = "device_breakdowns_toggle"
                    ) {
                        DeviceVisualChartsSection(audit = audit)
                        Spacer(modifier = Modifier.height(14.dp))
                        PermissionOverviewCard(apps = audit.apps)
                        Spacer(modifier = Modifier.height(14.dp))
                        SpecialAccessOverviewCard(apps = audit.apps)
                    }
                }

                // Progressive disclosure: Device Posture Settings
                item {
                    val attentionChecks = audit.postureChecks.count { it.state == PostureCheckState.ATTENTION }
                    ExpandableDetailsSection(
                        title = "Device security settings",
                        subtitle = if (attentionChecks > 0) {
                            "$attentionChecks setting(s) need attention · Android ${audit.androidVersion}"
                        } else {
                            "OS patch, lock screen, biometrics & restricted Android settings"
                        },
                        expanded = postureExpanded,
                        onToggle = { postureExpanded = !postureExpanded },
                        toggleTestTag = "device_posture_toggle"
                    ) {
                        DevicePostureSection(
                            checks = audit.postureChecks,
                            restrictedExpanded = restrictedExpanded,
                            onToggleRestricted = { restrictedExpanded = !restrictedExpanded }
                        )
                    }
                }

                // Searchable Application List (paginated to top 10 unless searching/filtering or expanded)
                item {
                    Spacer(modifier = Modifier.height(4.dp))
                    SectionHeading(title = "Apps reviewed (${filteredApps.size})")
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = { searchQuery = it },
                        placeholder = { Text("Search apps by name or package") },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Filled.Search,
                                contentDescription = null
                            )
                        },
                        trailingIcon = if (searchQuery.isNotEmpty()) {
                            {
                                IconButton(onClick = { searchQuery = "" }) {
                                    Icon(
                                        imageVector = Icons.Filled.Close,
                                        contentDescription = "Clear search"
                                    )
                                }
                            }
                        } else {
                            null
                        },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("device_app_search")
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    LazyRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        items(DeviceAppFilter.entries) { filter ->
                            FilterChip(
                                selected = selectedFilter == filter,
                                onClick = { selectedFilter = filter },
                                label = { Text(filter.label) },
                                modifier = Modifier.testTag(filter.testTag)
                            )
                        }
                    }
                }

                if (filteredApps.isEmpty()) {
                    item {
                        InformationalNotice(
                            text = "No apps match your current search or filter."
                        )
                    }
                } else {
                    val isSearchingOrFiltering = searchQuery.isNotBlank() || selectedFilter != DeviceAppFilter.ALL
                    val visibleApps = if (showAllApps || isSearchingOrFiltering) {
                        filteredApps
                    } else {
                        filteredApps.take(10)
                    }
                    items(visibleApps, key = { "app_${it.packageName}" }) { app ->
                        AppInventoryRowCard(
                            app = app,
                            onClick = { onOpenAppDetail(audit.id, app.packageName) }
                        )
                    }
                    if (!isSearchingOrFiltering && filteredApps.size > 10) {
                        item {
                            androidx.compose.material3.OutlinedButton(
                                onClick = { showAllApps = !showAllApps },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("device_show_all_apps_button")
                            ) {
                                Text(
                                    if (showAllApps) {
                                        "Show first 10 apps"
                                    } else {
                                        "View all ${filteredApps.size} applications"
                                    }
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (onNavigateBack != null) {
        Scaffold(
            modifier = modifier.fillMaxSize(),
            containerColor = MaterialTheme.colorScheme.background,
            contentWindowInsets = WindowInsets.safeDrawing,
            topBar = {
                SentinelSubScreenTopBar(
                    title = stringResource(R.string.feature_device_security),
                    subtitle = "Device posture & app permission audit",
                    onNavigateBack = onNavigateBack,
                    backTestTag = "device_audit_back_button",
                    actions = {
                        if (audit != null && onAddToCase != null) {
                            IconButton(
                                onClick = { onAddToCase(audit) },
                                modifier = Modifier.testTag("device_audit_add_to_case_button")
                            ) {
                                Icon(
                                    imageVector = androidx.compose.material.icons.Icons.Filled.CreateNewFolder,
                                    contentDescription = "Add device audit to case"
                                )
                            }
                        }
                    }
                )
            }
        ) { innerPadding ->
            content(
                Modifier
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
            )
        }
    } else {
        content(modifier)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeviceAuditHeroCard(
    audit: DeviceAuditRecord?,
    isRunning: Boolean,
    onRunAudit: () -> Unit
) {
    val colors = LocalSentinelColors.current

    SentinelCard {
        if (audit != null) {
            val (compLabel, compBg, compFg) = when (audit.completeness) {
                InventoryCompleteness.FULL -> Triple("Full app list", colors.positiveBg, colors.positiveFg)
                InventoryCompleteness.PARTIAL -> Triple("Partial app list", colors.infoBg, colors.infoFg)
                InventoryCompleteness.UNAVAILABLE -> Triple("List unavailable", colors.warningBg, colors.warningFg)
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Column(modifier = Modifier.align(Alignment.CenterVertically)) {
                    val reviewHeadline = when (audit.attentionFindingCount) {
                        0 -> "No urgent issues found"
                        1 -> "1 item to review"
                        else -> "${audit.attentionFindingCount} items to review"
                    }
                    Text(
                        text = reviewHeadline,
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "Last checked ${SentinelCopy.friendlyDate(audit.completedAtUtcMs)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                StatusPill(
                    text = compLabel,
                    backgroundColor = compBg,
                    contentColor = compFg,
                    modifier = Modifier.align(Alignment.CenterVertically)
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            KeyValueLine("Apps reviewed", "${audit.apps.size}")
            KeyValueLine(
                "Findings summary",
                "${audit.attentionFindingCount} item(s) to review across ${audit.affectedAppsCount} app(s)"
            )
            KeyValueLine("Apps with special access", "${audit.specialAccessAppsCount}")
            KeyValueLine("Audit coverage", compLabel)

            if (audit.completeness != InventoryCompleteness.FULL) {
                Spacer(modifier = Modifier.height(10.dp))
                InformationalNotice(text = audit.completenessReason)
            }

            Spacer(modifier = Modifier.height(14.dp))
        } else {
            Text(
                text = "Review visible apps, permissions, special access, and basic Android security settings privately on this device.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(14.dp))
        }

        Button(
            onClick = onRunAudit,
            enabled = !isRunning,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("device_audit_run_button")
        ) {
            if (isRunning) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary
                )
                Spacer(modifier = Modifier.width(10.dp))
                Text("Checking device…")
            } else {
                Text(stringResource(R.string.device_audit_run_cta))
            }
        }
    }
}

@Composable
private fun DeviceVisualChartsSection(audit: DeviceAuditRecord) {
    val colors = LocalSentinelColors.current
    val downloadedCount = audit.apps.count { !it.isSystemApp }
    val systemCount = audit.apps.size - downloadedCount
    SegmentedDistributionBar(
        title = "Visible app composition",
        subtitle = if (audit.completeness == InventoryCompleteness.FULL) {
            "All ${audit.apps.size} apps reported by Android PackageManager."
        } else {
            "Visible apps returned under Android 11+ package visibility rules."
        },
        segments = listOf(
            ChartSegment("Downloaded", downloadedCount, MaterialTheme.colorScheme.primary),
            ChartSegment("System", systemCount, colors.mutedFg)
        ),
        emptyMessage = "No installed apps were returned in this audit snapshot.",
        barTestTag = "device_app_coverage_chart"
    )

    val actionable = audit.findings.filter { it.severity != Severity.INFO }
    val criticalHigh = actionable.count { it.severity == Severity.CRITICAL || it.severity == Severity.HIGH }
    val medium = actionable.count { it.severity == Severity.MEDIUM }
    val low = actionable.count { it.severity == Severity.LOW }
    Spacer(modifier = Modifier.height(12.dp))
    SegmentedDistributionBar(
        title = "Findings by severity",
        segments = listOf(
            ChartSegment("High / Critical", criticalHigh, colors.criticalFg),
            ChartSegment("Review", medium, colors.warningFg),
            ChartSegment("Note", low, colors.infoFg)
        ),
        emptyMessage = "No security findings to review from this device check.",
        barTestTag = "device_severity_chart"
    )
}

@Composable
private fun AuditHistoryStrip(
    history: List<DeviceAuditSummary>,
    activeAuditId: String?,
    onSelectAudit: (String) -> Unit
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Previous checks (${history.size})")
        Spacer(modifier = Modifier.height(6.dp))
        LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            items(history, key = { it.id }) { item ->
                FilterChip(
                    selected = item.id == activeAuditId,
                    onClick = { onSelectAudit(item.id) },
                    label = {
                        Text("${SentinelCopy.friendlyDate(item.completedAtUtcMs)} · ${item.appsReviewedCount} apps")
                    }
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeviceAuditComparisonCard(
    comparison: DeviceAuditComparisonSummary,
    currentAuditId: String,
    onOpenAppDetail: (auditId: String, packageName: String) -> Unit
) {
    val colors = LocalSentinelColors.current
    var detailsExpanded by remember(comparison.previousAuditId, currentAuditId) {
        mutableStateOf(false)
    }

    SentinelCard(modifier = Modifier.testTag("device_audit_comparison_card")) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = "Since your last check",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
            if (comparison.status == DeviceAuditComparisonStatus.COMPARABLE && comparison.isPartialVisibility) {
                StatusPill(
                    text = "Partial app list",
                    backgroundColor = colors.infoBg,
                    contentColor = colors.infoFg,
                    modifier = Modifier.align(Alignment.CenterVertically)
                )
            }
        }

        Spacer(modifier = Modifier.height(4.dp))

        if (comparison.status != DeviceAuditComparisonStatus.COMPARABLE) {
            Text(
                text = "No comparable previous audit available",
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.testTag("device_audit_comparison_empty")
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = comparison.honestyNotice
                    ?: "Run another device check later to see how visible apps, sensitive permissions, and findings change.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            return@SentinelCard
        }

        comparison.previousCompletedAtUtcMs?.let { prevMs ->
            Text(
                text = "Compared with ${SentinelCopy.friendlyDate(prevMs)}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
        }

        val addedLabel = if (comparison.isPartialVisibility) {
            "Newly visible apps"
        } else {
            "New apps seen"
        }
        val removedLabel = if (comparison.isPartialVisibility) {
            "No longer visible in scan"
        } else {
            "Apps no longer listed"
        }

        KeyValueLine(addedLabel, "${comparison.newlyVisibleApps.size}")
        KeyValueLine(removedLabel, "${comparison.noLongerVisibleApps.size}")
        KeyValueLine(
            "Sensitive permission changes",
            "+${comparison.newlyGrantedPermissions.size} granted · -${comparison.noLongerGrantedPermissions.size} no longer granted"
        )
        KeyValueLine("Special access changes", "${comparison.specialAccessChanges.size}")
        KeyValueLine(
            "Actionable observations",
            "+${comparison.newFindings.size} new · -${comparison.resolvedFindings.size} resolved"
        )
        if (comparison.unobservableTransitionsCount > 0) {
            KeyValueLine(
                "Unobservable changes skipped",
                "${comparison.unobservableTransitionsCount}"
            )
        }

        comparison.honestyNotice?.let { notice ->
            Spacer(modifier = Modifier.height(8.dp))
            InformationalNotice(text = notice)
        }

        if (!comparison.hasAnyChanges) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "No observable changes detected between these two device checks.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            Spacer(modifier = Modifier.height(10.dp))
            ExpandableDetailsSection(
                title = "Inspect changes",
                subtitle = "Tap an app or permission change to open its current details",
                expanded = detailsExpanded,
                onToggle = { detailsExpanded = !detailsExpanded },
                toggleTestTag = "device_comparison_details_toggle"
            ) {
                if (comparison.newlyVisibleApps.isNotEmpty()) {
                    Text(
                        text = addedLabel,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    comparison.newlyVisibleApps.take(8).forEach { app ->
                        SentinelCard(
                            onClick = { onOpenAppDetail(currentAuditId, app.packageName) },
                            modifier = Modifier
                                .padding(vertical = 3.dp)
                                .testTag("comparison_app_${app.packageName}")
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = app.appName,
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = app.packageName,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                    contentDescription = "Inspect ${app.appName}",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                }

                if (comparison.noLongerVisibleApps.isNotEmpty()) {
                    Text(
                        text = removedLabel,
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    comparison.noLongerVisibleApps.take(8).forEach { app ->
                        KeyValueLine(
                            label = app.appName,
                            value = app.packageName,
                            monospaceValue = true
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                }

                if (comparison.permissionChanges.isNotEmpty()) {
                    Text(
                        text = "Sensitive permission changes",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    comparison.permissionChanges.take(10).forEachIndexed { idx, change ->
                        val isGranted = change.direction == PermissionChangeDirection.NEWLY_GRANTED
                        SentinelCard(
                            onClick = { onOpenAppDetail(currentAuditId, change.packageName) },
                            modifier = Modifier
                                .padding(vertical = 3.dp)
                                .testTag("comparison_perm_${change.packageName}_$idx")
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                    Text(
                                        text = "${change.appName} · ${change.category.displayName}",
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    Text(
                                        text = change.permissionName.substringAfterLast('.'),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                StatusPill(
                                    text = if (isGranted) "Newly granted" else "No longer granted",
                                    backgroundColor = if (isGranted) colors.warningBg else colors.positiveBg,
                                    contentColor = if (isGranted) colors.warningFg else colors.positiveFg
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                }

                if (comparison.specialAccessChanges.isNotEmpty()) {
                    Text(
                        text = "Special access changes",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    comparison.specialAccessChanges.take(8).forEachIndexed { idx, change ->
                        val grantedNow = change.currentState == SpecialAccessState.GRANTED
                        SentinelCard(
                            onClick = { onOpenAppDetail(currentAuditId, change.packageName) },
                            modifier = Modifier
                                .padding(vertical = 3.dp)
                                .testTag("comparison_special_${change.packageName}_$idx")
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = "${change.appName} · ${change.type.displayName}",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f).padding(end = 8.dp)
                                )
                                StatusPill(
                                    text = if (grantedNow) "Granted" else "Not granted",
                                    backgroundColor = if (grantedNow) colors.warningBg else colors.positiveBg,
                                    contentColor = if (grantedNow) colors.warningFg else colors.positiveFg
                                )
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                }

                if (comparison.newFindings.isNotEmpty() || comparison.resolvedFindings.isNotEmpty()) {
                    Text(
                        text = "Finding changes",
                        style = MaterialTheme.typography.labelLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    comparison.newFindings.take(6).forEach { f ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = f.title,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            StatusPill(
                                text = "New",
                                backgroundColor = colors.warningBg,
                                contentColor = colors.warningFg
                            )
                        }
                    }
                    comparison.resolvedFindings.take(6).forEach { f ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 3.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = f.title,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            StatusPill(
                                text = "Resolved",
                                backgroundColor = colors.positiveBg,
                                contentColor = colors.positiveFg
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DeviceFindingCard(finding: Finding) {
    val colors = LocalSentinelColors.current
    var expanded by remember { mutableStateOf(false) }

    val (bg, fg, icon) = when (finding.severity) {
        Severity.CRITICAL, Severity.HIGH -> Triple(colors.criticalBg, colors.criticalFg, Icons.Filled.Warning)
        Severity.MEDIUM -> Triple(colors.warningBg, colors.warningFg, Icons.Filled.Warning)
        Severity.LOW, Severity.INFO -> Triple(colors.infoBg, colors.infoFg, Icons.Filled.Info)
    }

    SentinelCard(borderColor = fg.copy(alpha = 0.28f)) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier
                    .align(Alignment.CenterVertically)
                    .padding(end = 8.dp)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = fg,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = finding.title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            StatusPill(
                text = when (finding.severity) {
                    Severity.CRITICAL, Severity.HIGH -> "High priority"
                    Severity.MEDIUM -> "Review"
                    Severity.LOW -> "Note"
                    Severity.INFO -> "Info"
                },
                backgroundColor = bg,
                contentColor = fg,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = finding.explanation,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        finding.params["remediation"]?.let { remediation ->
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "What you can do: $remediation",
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
        Spacer(modifier = Modifier.height(8.dp))
        ExpandableDetailsSection(
            title = "Evidence & details",
            subtitle = "Impact, source, and technical observation",
            expanded = expanded,
            onToggle = { expanded = !expanded },
            toggleTestTag = "finding_evidence_toggle_${finding.id}"
        ) {
            KeyValueLine("Finding ID", finding.code, monospaceValue = true)
            KeyValueLine("Confidence", finding.confidence.name.lowercase().replaceFirstChar { it.uppercase() })
            finding.params["detection_source"]?.let { KeyValueLine("Source", it, monospaceValue = true) }
            finding.params["impact"]?.let {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Potential impact: $it",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            finding.evidence.forEach { ev ->
                KeyValueLine(ev.label, ev.value ?: "—", monospaceValue = true)
            }
        }
    }
}

@Composable
private fun PermissionOverviewCard(apps: List<AppSnapshot>) {
    val colors = LocalSentinelColors.current
    val primaryColor = MaterialTheme.colorScheme.primary
    val categories = remember(apps) {
        PermissionCategory.entries
            .filter { it.isSensitive }
            .map { cat ->
                val grantedCount = apps.count { app ->
                    app.permissions.any { it.category == cat && it.granted == true }
                }
                val requestedCount = apps.count { app ->
                    app.permissions.any { it.category == cat && it.requested }
                }
                Triple(cat, grantedCount, requestedCount)
            }
            .filter { it.second > 0 || it.third > 0 }
            .sortedByDescending { it.second * 1000 + it.third }
    }

    val barItems = remember(categories, primaryColor, colors) {
        categories.map { (cat, granted, requested) ->
            HorizontalBarItem(
                label = cat.displayName,
                primaryValue = granted,
                secondaryValue = requested,
                valueText = "$granted allowed · $requested requested",
                primaryColor = primaryColor,
                secondaryColor = colors.infoFg.copy(alpha = 0.28f)
            )
        }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Permission overview")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            if (categories.isNotEmpty()) {
                Text(
                    text = "Requesting a permission does not mean an app has access—the darker bar shows allowed apps against total apps requesting it.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(12.dp))
            }
            HorizontalCountBarList(
                items = barItems,
                emptyMessage = "No sensitive permissions were observed among the visible apps.",
                chartTestTag = "device_permission_chart"
            )
        }
    }
}

@Composable
private fun SpecialAccessOverviewCard(apps: List<AppSnapshot>) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Special access overview")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            SpecialAccessType.entries.forEachIndexed { idx, type ->
                val grantedCount = apps.count { app ->
                    app.specialAccess.any { it.type == type && it.state == SpecialAccessState.GRANTED }
                }
                val allUnobservable = apps.isNotEmpty() && apps.all { app ->
                    app.specialAccess.firstOrNull { it.type == type }?.state == SpecialAccessState.UNOBSERVABLE
                }
                val value = when {
                    allUnobservable -> "Restricted by Android"
                    grantedCount == 1 -> "1 active app"
                    grantedCount > 1 -> "$grantedCount active apps"
                    else -> "None detected"
                }
                KeyValueLine(label = type.displayName, value = value)
                if (idx < SpecialAccessType.entries.lastIndex) {
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 4.dp),
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun DevicePostureSection(
    checks: List<DevicePostureCheck>,
    restrictedExpanded: Boolean,
    onToggleRestricted: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val observable = remember(checks) { checks.filter { it.state != PostureCheckState.UNOBSERVABLE } }
    val restricted = remember(checks) { checks.filter { it.state == PostureCheckState.UNOBSERVABLE } }

    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Device settings")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            observable.forEachIndexed { idx, check ->
                val (bg, fg) = when (check.state) {
                    PostureCheckState.PASS -> colors.positiveBg to colors.positiveFg
                    PostureCheckState.ATTENTION -> colors.warningBg to colors.warningFg
                    else -> colors.mutedBg to colors.mutedFg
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
                            text = check.title,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = check.explanation,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    StatusPill(
                        text = check.valueLabel,
                        backgroundColor = bg,
                        contentColor = fg
                    )
                }
                if (idx < observable.lastIndex) {
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 10.dp),
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                }
            }
        }

        if (restricted.isNotEmpty()) {
            Spacer(modifier = Modifier.height(10.dp))
            ExpandableDetailsSection(
                title = "Settings Android restricts apps from checking",
                subtitle = "USB debugging, Developer options, storage encryption, and Play Protect",
                expanded = restrictedExpanded,
                onToggle = onToggleRestricted,
                toggleTestTag = "device_restricted_settings_toggle"
            ) {
                restricted.forEachIndexed { idx, check ->
                    Text(
                        text = check.title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = check.explanation,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    if (idx < restricted.lastIndex) {
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 8.dp),
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AppInventoryRowCard(
    app: AppSnapshot,
    onClick: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val iconLoader = LocalAppIconLoader.current
    val iconBitmap = remember(app.packageName) { iconLoader(app.packageName) }
    val grantedSensitiveCount = app.grantedSensitiveCategories.size
    val grantedSpecialCount = app.grantedSpecialAccessTypes.size

    SentinelCard(
        onClick = onClick,
        modifier = Modifier.testTag("device_app_card_${app.packageName}")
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
                if (iconBitmap != null) {
                    Image(
                        bitmap = iconBitmap,
                        contentDescription = null,
                        modifier = Modifier.size(34.dp)
                    )
                } else {
                    Icon(
                        imageVector = Icons.Filled.Android,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(22.dp)
                    )
                }
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = app.appName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = app.packageName,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    StatusPill(
                        text = if (app.isSystemApp) "System" else "Downloaded",
                        backgroundColor = colors.mutedBg,
                        contentColor = colors.mutedFg
                    )
                    if (grantedSensitiveCount > 0) {
                        StatusPill(
                            text = "$grantedSensitiveCount sensitive allowed",
                            backgroundColor = colors.infoBg,
                            contentColor = colors.infoFg
                        )
                    }
                    if (grantedSpecialCount > 0) {
                        StatusPill(
                            text = "$grantedSpecialCount special access",
                            backgroundColor = colors.warningBg,
                            contentColor = colors.warningFg
                        )
                    }
                }
            }
            Icon(
                imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = "Inspect app",
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
