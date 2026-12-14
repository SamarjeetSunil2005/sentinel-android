package com.example.sentinel.feature.deviceaudit

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Android
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.sentinel.core.designsystem.ChartSegment
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.MonospaceHashWell
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalAppIconLoader
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SegmentedDistributionBar
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.device.AppSnapshot
import com.example.sentinel.engine.device.SpecialAccessState
import com.example.sentinel.engine.model.Finding

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AppAuditDetailScreen(
    auditId: String,
    packageName: String,
    viewModel: DeviceAuditViewModel,
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val audit by remember(auditId) { viewModel.observeAudit(auditId) }.collectAsStateWithLifecycle()
    val app = remember(audit, packageName) {
        audit?.apps?.firstOrNull { it.packageName == packageName }
    }
    val appFindings = remember(audit, packageName) {
        audit?.findings?.filter { it.params["package_name"] == packageName }.orEmpty()
    }

    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val context = LocalContext.current
    val iconLoader = LocalAppIconLoader.current
    var techExpanded by remember { mutableStateOf(false) }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            SentinelSubScreenTopBar(
                title = app?.appName ?: "App details",
                subtitle = app?.packageName,
                onNavigateBack = onNavigateBack,
                backTestTag = "app_detail_back_button"
            )
        }
    ) { innerPadding ->
        if (app == null) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
                    .padding(20.dp),
                contentAlignment = Alignment.Center
            ) {
                FriendlyEmptyState(
                    icon = Icons.Filled.Android,
                    title = "App record not found",
                    body = "This app snapshot is no longer in the selected device check."
                )
            }
            return@Scaffold
        }

        val iconBitmap = remember(app.packageName) { iconLoader(app.packageName) }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .testTag("app_detail_screen"),
            contentPadding = PaddingValues(
                start = layout.horizontalPadding,
                end = layout.horizontalPadding,
                top = 8.dp,
                bottom = layout.verticalPadding
            ),
            verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
        ) {
            // App Identity Card
            item {
                SentinelCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier
                                .size(52.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(MaterialTheme.colorScheme.surfaceVariant),
                            contentAlignment = Alignment.Center
                        ) {
                            if (iconBitmap != null) {
                                Image(
                                    bitmap = iconBitmap,
                                    contentDescription = null,
                                    modifier = Modifier.size(44.dp)
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Filled.Android,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(28.dp)
                                )
                            }
                        }
                        Spacer(modifier = Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = app.appName,
                                style = MaterialTheme.typography.titleLarge,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = app.packageName,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                StatusPill(
                                    text = if (app.isSystemApp) "System app" else "Downloaded app",
                                    backgroundColor = colors.mutedBg,
                                    contentColor = colors.mutedFg
                                )
                                StatusPill(
                                    text = "Version ${app.versionName ?: app.versionCode.toString()}",
                                    backgroundColor = colors.infoBg,
                                    contentColor = colors.infoFg
                                )
                            }
                        }
                    }
                }
            }

            // Security Observations & Recommendations
            item {
                AppObservationsSection(appFindings = appFindings)
            }

            // Permission Overview (Allowed vs Requested)
            item {
                AppPermissionsSection(app = app)
            }

            // Special Access
            item {
                AppSpecialAccessSection(app = app)
            }

            // Level 2: Expandable Technical Details
            item {
                ExpandableDetailsSection(
                    title = "Technical details",
                    subtitle = "Package info, signing certificate, installer, and raw permissions",
                    expanded = techExpanded,
                    onToggle = { techExpanded = !techExpanded },
                    toggleTestTag = "app_technical_details_toggle"
                ) {
                    KeyValueLine("Package ID", app.packageName, monospaceValue = true)
                    KeyValueLine("Version code", app.versionCode.toString(), monospaceValue = true)
                    KeyValueLine("Target SDK", "API ${app.targetSdk}", monospaceValue = true)
                    app.minSdk?.let { KeyValueLine("Minimum SDK", "API $it", monospaceValue = true) }
                    KeyValueLine("Debuggable build", when (app.isDebuggable) {
                        true -> "Yes"
                        false -> "No"
                        null -> "Unknown"
                    })
                    KeyValueLine("Installer", app.installerPackage ?: "Not reported", monospaceValue = true)
                    app.installedAtUtcMs?.let { KeyValueLine("First installed", SentinelCopy.friendlyDate(it)) }
                    app.updatedAtUtcMs?.let { KeyValueLine("Last updated", SentinelCopy.friendlyDate(it)) }

                    app.signingCertSha256?.let { sha256 ->
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 10.dp),
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                        MonospaceHashWell(
                            label = "Signing certificate SHA-256",
                            value = sha256,
                            onCopy = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                cm?.setPrimaryClip(ClipData.newPlainText("Certificate SHA-256", sha256))
                            },
                            copyTag = "copy_cert_sha256_button"
                        )
                    }

                    if (app.permissions.isNotEmpty()) {
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 10.dp),
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                        Text(
                            text = "Raw Android permissions (${app.permissions.size})",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        app.permissions.take(40).forEach { perm ->
                            val status = when (perm.granted) {
                                true -> "Granted"
                                false -> "Not granted"
                                null -> "Unobservable"
                            }
                            KeyValueLine(
                                label = perm.permissionName.removePrefix("android.permission."),
                                value = status,
                                monospaceValue = true
                            )
                        }
                        if (app.permissions.size > 40) {
                            Text(
                                text = "Showing first 40 of ${app.permissions.size} declared permissions.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppObservationsSection(appFindings: List<Finding>) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Security observations")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            if (appFindings.isEmpty()) {
                Text(
                    text = "No unusual app-level security observations were recorded in this check.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Recommendation: Review granted permissions below and remove apps you no longer use.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
            } else {
                appFindings.forEachIndexed { idx, finding ->
                    Text(
                        text = finding.title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = finding.explanation,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    finding.params["remediation"]?.let { rec ->
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "Recommendation: $rec",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    if (idx < appFindings.lastIndex) {
                        HorizontalDivider(
                            modifier = Modifier.padding(vertical = 10.dp),
                            color = MaterialTheme.colorScheme.outlineVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AppPermissionsSection(app: AppSnapshot) {
    val colors = LocalSentinelColors.current
    val grantedCategories = remember(app) {
        app.permissions.filter { it.granted == true && it.isSensitive }
            .map { it.category }
            .distinct()
    }
    val requestedOnlyCategories = remember(app) {
        app.permissions.filter { it.granted != true && it.isSensitive }
            .map { it.category }
            .distinct()
            .filterNot { it in grantedCategories }
    }
    val allowedSensitiveRawCount = remember(app) {
        app.permissions.count { it.granted == true && it.isSensitive }
    }
    val ungrantedSensitiveRawCount = remember(app) {
        app.permissions.count { it.granted != true && it.isSensitive }
    }
    val otherDeclaredRawCount = remember(app) {
        app.permissions.count { !it.isSensitive }
    }

    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Permissions")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            SegmentedDistributionBar(
                title = "Declared permissions (${app.permissions.size})",
                segments = listOf(
                    ChartSegment("Sensitive allowed", allowedSensitiveRawCount, colors.warningFg),
                    ChartSegment("Sensitive not allowed", ungrantedSensitiveRawCount, colors.infoFg),
                    ChartSegment("Standard", otherDeclaredRawCount, colors.mutedFg)
                ),
                emptyMessage = "This app declares no Android permissions.",
                barTestTag = "app_permission_summary_chart"
            )

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 12.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )

            Text(
                text = "Allowed sensitive permissions (${grantedCategories.size})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            if (grantedCategories.isEmpty()) {
                Text(
                    text = "No sensitive runtime permissions are currently observed as allowed.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                grantedCategories.forEach { cat ->
                    KeyValueLine(cat.displayName, "Allowed")
                    Text(
                        text = cat.plainDescription,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                }
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 10.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )

            Text(
                text = "Requested, not allowed (${requestedOnlyCategories.size})",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(4.dp))
            if (requestedOnlyCategories.isEmpty()) {
                Text(
                    text = "No additional sensitive permissions declared.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                Text(
                    text = requestedOnlyCategories.joinToString(" · ") { it.displayName },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(modifier = Modifier.height(6.dp))
                InformationalNotice(
                    text = "Declaring a permission in an app's manifest does not grant access unless you allow it."
                )
            }
        }
    }
}

@Composable
private fun AppSpecialAccessSection(app: AppSnapshot) {
    val colors = LocalSentinelColors.current

    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Special access")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            app.specialAccess.forEachIndexed { idx, access ->
                val (pillLabel, bg, fg) = when (access.state) {
                    SpecialAccessState.GRANTED -> Triple("Allowed", colors.warningBg, colors.warningFg)
                    SpecialAccessState.NOT_GRANTED -> Triple("Not allowed", colors.positiveBg, colors.positiveFg)
                    SpecialAccessState.UNOBSERVABLE -> Triple("Restricted by Android", colors.mutedBg, colors.mutedFg)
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
                            text = access.type.displayName,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = access.detail,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    StatusPill(
                        text = pillLabel,
                        backgroundColor = bg,
                        contentColor = fg
                    )
                }
                if (idx < app.specialAccess.lastIndex) {
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 10.dp),
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                }
            }
        }
    }
}
