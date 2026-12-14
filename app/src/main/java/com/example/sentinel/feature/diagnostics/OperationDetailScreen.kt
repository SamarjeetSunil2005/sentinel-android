package com.example.sentinel.feature.diagnostics

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Info
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.OperationWaterfallChart
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.OperationStatus
import com.example.sentinel.engine.diagnostics.OperationStep
import com.example.sentinel.engine.diagnostics.OperationWaterfallCalculator
import com.example.sentinel.engine.diagnostics.StepStatus
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OperationDetailScreen(
    operationId: String,
    viewModel: DiagnosticsViewModel,
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val detailFlow = remember(operationId) { viewModel.observeOperationDetail(operationId) }
    val detail by detailFlow.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var metadataExpanded by remember { mutableStateOf(false) }
    var waterfallExpanded by remember { mutableStateOf(false) }

    fun copyValue(label: String, value: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboard?.setPrimaryClip(ClipData.newPlainText(label, value))
        scope.launch { snackbarHostState.showSnackbar("Copied $label") }
    }

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("operation_detail_screen"),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            SentinelSubScreenTopBar(
                title = detail?.run?.operationType?.displayLabel ?: "Operation Report",
                subtitle = "Execution timeline & stage telemetry",
                onNavigateBack = onNavigateBack,
                backTestTag = "op_detail_back_button"
            )
        }
    ) { innerPadding ->
        val current = detail
        if (current == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
                    .padding(horizontal = layout.horizontalPadding, vertical = 8.dp)
            ) {
                FriendlyEmptyState(
                    icon = Icons.Filled.Info,
                    title = "Operation not found",
                    body = "This operation record may have been pruned or removed.",
                    actionLabel = "Back",
                    onAction = onNavigateBack
                )
            }
            return@Scaffold
        }

        val run = current.run
        val durationText = when {
            run.durationMs != null -> "${run.durationMs} ms"
            run.status == OperationStatus.RUNNING -> "Running"
            else -> "Unavailable"
        }
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .testTag("operation_detail_list"),
            contentPadding = PaddingValues(
                start = layout.horizontalPadding,
                end = layout.horizontalPadding,
                top = 8.dp,
                bottom = layout.verticalPadding
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            // Summary header card
            item {
                SentinelCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = run.operationType.displayLabel,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f)
                        )
                        OperationStatusPill(status = run.status)
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = run.summaryText.ifBlank { run.summaryCode },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    KeyValueLine("Duration", durationText, monospaceValue = true)
                    KeyValueLine("Security checks", "${run.checksRunCount} run · ${run.checksSkippedCount} skipped")
                    KeyValueLine("Findings / Limits", "${run.findingsCount} findings · ${run.limitsHitCount} limits hit")
                    Spacer(modifier = Modifier.height(10.dp))
                    ExpandableDetailsSection(
                        title = "Technical execution metadata",
                        subtitle = "Operation & trace IDs, timestamps, versions & recorder status",
                        expanded = metadataExpanded,
                        onToggle = { metadataExpanded = !metadataExpanded },
                        toggleTestTag = "op_metadata_toggle"
                    ) {
                        CopyableIdRow(
                            label = "Operation ID",
                            value = run.id,
                            onCopy = { copyValue("Operation ID", run.id) },
                            testTag = "op_copy_id_button"
                        )
                        CopyableIdRow(
                            label = "Trace ID",
                            value = run.traceId,
                            onCopy = { copyValue("Trace ID", run.traceId) },
                            testTag = "op_copy_trace_button"
                        )
                        KeyValueLine("Module / Trigger", "${run.sourceModule.name} · ${run.trigger.name}")
                        KeyValueLine("Started (UTC)", SentinelFormatters.formatUtcTimestamp(run.startedAtUtcMs), monospaceValue = true)
                        run.finishedAtUtcMs?.let {
                            KeyValueLine("Finished (UTC)", SentinelFormatters.formatUtcTimestamp(it), monospaceValue = true)
                        }
                        KeyValueLine("Execution stages", "${current.steps.size} recorded")
                        KeyValueLine(
                            "Logging completeness",
                            "${run.loggingCompleteness.name} (recorder completeness, not analysis coverage)"
                        )
                        KeyValueLine("App / Engine", "v${run.appVersion} · engine ${run.engineVersion}", monospaceValue = true)
                        run.rulesetVersion?.let { KeyValueLine("Ruleset", it, monospaceValue = true) }
                        KeyValueLine("Environment", run.environment, monospaceValue = true)
                        run.resultRefId?.let { refId ->
                            KeyValueLine("Linked result", "${run.resultRefKind ?: "RESULT"}:$refId", monospaceValue = true)
                        }
                    }
                }
            }

            // Error diagnosis card when failed or interrupted
            if (run.status == OperationStatus.FAILED || run.status == OperationStatus.INTERRUPTED) {
                val catalogEntry = DiagnosticErrorCatalog.lookupOrDefault(run.summaryCode)
                item {
                    SentinelCard(
                        containerColor = colors.criticalBg.copy(alpha = 0.55f),
                        borderColor = colors.criticalFg.copy(alpha = 0.25f),
                        modifier = Modifier.testTag("op_error_diagnosis_card")
                    ) {
                        Text(
                            text = "Diagnostic Code: ${catalogEntry.code}",
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = colors.criticalFg,
                            fontWeight = FontWeight.SemiBold
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = catalogEntry.userMessage,
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = catalogEntry.technicalExplanation,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        KeyValueLine("Retryable", if (catalogEntry.retryable) "Yes" else "No")
                        KeyValueLine("Recommended action", catalogEntry.recoveryAction)
                    }
                }
            }

            // Visual Execution Timeline (V4 Progressive Disclosure)
            if (current.steps.isNotEmpty()) {
                item(key = "op_waterfall_section") {
                    val waterfall = remember(run, current.steps) {
                        OperationWaterfallCalculator.buildWaterfall(run, current.steps)
                    }
                    ExpandableDetailsSection(
                        title = "Execution timeline",
                        subtitle = if (waterfall.hasAnyTimedStage) {
                            "${waterfall.stages.size} stages · ${waterfall.totalSpanMs} ms span"
                        } else {
                            "${waterfall.stages.size} stages · timing unavailable"
                        },
                        expanded = waterfallExpanded,
                        onToggle = { waterfallExpanded = !waterfallExpanded },
                        toggleTestTag = "op_waterfall_toggle"
                    ) {
                        OperationWaterfallChart(
                            waterfall = waterfall,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }

            // Ordered Stage Timeline
            item {
                SectionHeading(title = "Stage Timeline (${current.steps.size})")
            }
            if (current.steps.isEmpty()) {
                item {
                    SentinelCard {
                        Text(
                            text = "No stage steps were recorded for this operation.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                items(current.steps, key = { it.id }) { step ->
                    OperationStepCard(step = step)
                }
            }

            // Related Logs
            if (current.relatedLogs.isNotEmpty()) {
                item {
                    SectionHeading(title = "Related Diagnostic Logs (${current.relatedLogs.size})")
                }
                items(current.relatedLogs, key = { it.id }) { log ->
                    SentinelCard {
                        Text(
                            text = "[${log.level.name}] ${log.component} · ${log.code}",
                            style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.primary
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = log.message,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        log.stackSummary?.let { stack ->
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = stack,
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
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
private fun CopyableIdRow(
    label: String,
    value: String,
    onCopy: () -> Unit,
    testTag: String
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        IconButton(
            onClick = onCopy,
            modifier = Modifier
                .size(48.dp)
                .testTag(testTag)
        ) {
            Icon(
                imageVector = Icons.Filled.ContentCopy,
                contentDescription = "Copy $label",
                modifier = Modifier.size(18.dp)
            )
        }
    }
}

@Composable
private fun OperationStepCard(step: OperationStep) {
    val colors = LocalSentinelColors.current
    var detailsExpanded by remember { mutableStateOf(false) }

    val (bg, fg) = when (step.status) {
        StepStatus.SUCCESS -> colors.positiveBg to colors.positiveFg
        StepStatus.SKIPPED -> colors.mutedBg to colors.mutedFg
        StepStatus.PARTIAL -> colors.warningBg to colors.warningFg
        StepStatus.FAILED -> colors.criticalBg to colors.criticalFg
        StepStatus.CANCELLED -> colors.mutedBg to colors.mutedFg
        StepStatus.STARTED -> colors.infoBg to colors.infoFg
    }

    SentinelCard(modifier = Modifier.testTag("op_step_card_${step.stageCode.lowercase()}")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = "${step.sequenceNo}. ${step.stageLabel}",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface
                )
                val stepDurationSuffix = when {
                    step.durationMs != null -> " · ${step.durationMs} ms"
                    step.status == StepStatus.STARTED -> " · Running"
                    else -> " · Unavailable"
                }
                Text(
                    text = step.stageCode + stepDurationSuffix,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            StatusPill(text = step.status.name, backgroundColor = bg, contentColor = fg)
        }

        val metaParts = buildList {
            step.bytesInput?.let { add("in=${SentinelFormatters.formatBytes(it)}") }
            step.bytesOutput?.let { add("out=${SentinelFormatters.formatBytes(it)}") }
            step.itemsProcessed?.let { add("processed=$it") }
            step.itemsEmitted?.let { add("emitted=$it") }
            step.skipReasonCode?.let { add("skip=$it") }
            step.limitCode?.let { add("limit=$it") }
            step.errorCode?.let { add("error=$it") }
        }
        if (metaParts.isNotEmpty()) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = metaParts.joinToString(" · "),
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (!step.detailsJson.isNullOrBlank() && step.detailsJson != "{}") {
            Spacer(modifier = Modifier.height(6.dp))
            ExpandableDetailsSection(
                title = "Stage details",
                subtitle = "Sanitized structured metadata",
                expanded = detailsExpanded,
                onToggle = { detailsExpanded = !detailsExpanded },
                toggleTestTag = "operation_step_details_toggle_${step.sequenceNo}"
            ) {
                Text(
                    text = step.detailsJson,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
        }
    }
}
