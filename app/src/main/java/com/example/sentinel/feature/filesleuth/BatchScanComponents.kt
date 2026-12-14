package com.example.sentinel.feature.filesleuth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyVerdictPill
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.engine.file.BatchItemStatus
import com.example.sentinel.engine.file.BatchPlan
import com.example.sentinel.engine.file.BatchScanItemRecord
import com.example.sentinel.engine.file.BatchScanRecord
import com.example.sentinel.engine.file.BatchScanStatus

@Composable
internal fun BatchPreScanReviewDialog(
    plan: BatchPlan,
    onConfirmStart: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalSentinelColors.current

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("batch_review_dialog"),
        title = {
            Text(text = "Review batch check (${plan.includedCount} ready)")
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = "Files are checked one at a time inside Sentinel's private storage. " +
                        "Limits: up to ${plan.maxFilesCap} files, " +
                        "${SentinelFormatters.formatBytes(plan.maxSingleFileBytesCap)} per file, " +
                        "${SentinelFormatters.formatBytes(plan.maxTotalBytesCap)} total.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                val totalLabel = buildString {
                    append("Estimated total: ${SentinelFormatters.formatBytes(plan.estimatedIncludedBytes)}")
                    if (plan.unknownSizeCount > 0) {
                        append(" (+${plan.unknownSizeCount} unknown size)")
                    }
                }
                Text(
                    text = totalLabel,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface
                )

                if (plan.excludedCount > 0) {
                    InformationalNotice(
                        text = "${plan.excludedCount} file(s) will be excluded because they exceed batch limits or duplicate another selection.",
                        modifier = Modifier.testTag("batch_review_excluded_notice")
                    )
                }

                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 260.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    itemsIndexed(plan.items) { idx, item ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("batch_review_item_$idx")
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = item.candidate.displayName,
                                    style = MaterialTheme.typography.bodyMedium,
                                    fontWeight = FontWeight.Medium,
                                    color = if (item.included) {
                                        MaterialTheme.colorScheme.onSurface
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant
                                    },
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f).padding(end = 8.dp)
                                )
                                StatusPill(
                                    text = if (item.included) {
                                        item.candidate.declaredSizeBytes?.let { SentinelFormatters.formatBytes(it) }
                                            ?: "Size unknown"
                                    } else {
                                        "Excluded"
                                    },
                                    backgroundColor = if (item.included) colors.mutedBg else colors.warningBg,
                                    contentColor = if (item.included) colors.mutedFg else colors.warningFg
                                )
                            }
                            item.exclusionReason?.let { reason ->
                                Text(
                                    text = reason.plainMessage,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.warningFg
                                )
                            }
                            if (idx < plan.items.lastIndex) {
                                HorizontalDivider(
                                    modifier = Modifier.padding(top = 6.dp),
                                    color = MaterialTheme.colorScheme.outlineVariant
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirmStart,
                enabled = plan.includedCount > 0,
                modifier = Modifier.testTag("batch_start_button")
            ) {
                Text("Start batch check")
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("batch_review_cancel_button")
            ) {
                Text("Cancel")
            }
        }
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun ActiveBatchQueueCard(
    batch: BatchScanRecord,
    activeItemProgress: Pair<String, ImportProgress>?,
    isExecuting: Boolean,
    onCancelCurrent: () -> Unit,
    onSkipItem: (String) -> Unit,
    onCancelRemaining: () -> Unit,
    onRetryFailed: (String) -> Unit,
    onOpenAnalysis: (String) -> Unit,
    onDismissFinished: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val (statusBg, statusFg) = batchStatusColors(batch.status)

    SentinelCard(modifier = Modifier.testTag("batch_queue_card")) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Column(modifier = Modifier.align(Alignment.CenterVertically)) {
                Text(
                    text = if (isExecuting) {
                        "Batch check in progress"
                    } else {
                        "Batch check summary"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "${batch.processedCount} of ${batch.totalCount} processed · " +
                        "${batch.completedCount} completed" +
                        (if (batch.failedCount > 0) " · ${batch.failedCount} failed" else "") +
                        (if (batch.flaggedCount > 0) " · ${batch.flaggedCount} flagged" else ""),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            StatusPill(
                text = batch.status.displayLabel,
                backgroundColor = statusBg,
                contentColor = statusFg,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        val progressFraction = if (batch.totalCount > 0) {
            (batch.processedCount.toFloat() / batch.totalCount.toFloat()).coerceIn(0f, 1f)
        } else {
            0f
        }
        LinearProgressIndicator(
            progress = { progressFraction },
            modifier = Modifier.fillMaxWidth()
        )

        Spacer(modifier = Modifier.height(10.dp))

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            if (isExecuting) {
                OutlinedButton(
                    onClick = onCancelCurrent,
                    modifier = Modifier.testTag("batch_cancel_current_button")
                ) {
                    Text("Cancel current")
                }
                OutlinedButton(
                    onClick = onCancelRemaining,
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                    modifier = Modifier.testTag("batch_cancel_remaining_button")
                ) {
                    Text("Cancel remaining")
                }
            } else {
                if (batch.retryableCount > 0) {
                    Button(
                        onClick = { onRetryFailed(batch.id) },
                        modifier = Modifier.testTag("batch_retry_failed_button")
                    ) {
                        Text("Retry unfinished (${batch.retryableCount})")
                    }
                }
                OutlinedButton(
                    onClick = onDismissFinished,
                    modifier = Modifier.testTag("batch_dismiss_button")
                ) {
                    Text("Hide summary")
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Spacer(modifier = Modifier.height(8.dp))

        batch.items.forEachIndexed { idx, item ->
            val currentProg = if (activeItemProgress?.first == item.id) activeItemProgress.second else null
            BatchItemRow(
                item = item,
                liveProgress = currentProg,
                isBatchRunning = isExecuting,
                onSkip = { onSkipItem(item.id) },
                onOpenAnalysis = onOpenAnalysis
            )
            if (idx < batch.items.lastIndex) {
                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 6.dp),
                    color = MaterialTheme.colorScheme.outlineVariant
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BatchItemRow(
    item: BatchScanItemRecord,
    liveProgress: ImportProgress?,
    isBatchRunning: Boolean,
    onSkip: () -> Unit,
    onOpenAnalysis: (String) -> Unit
) {
    val (bg, fg) = batchItemStatusColors(item.status)
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("batch_item_${item.sequenceNo}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = "${item.sequenceNo}. ${item.displayName}",
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.Medium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                val subtitle = when {
                    item.status == BatchItemStatus.SCANNING && liveProgress != null ->
                        liveProgress.stageLabel
                    !item.errorMessage.isNullOrBlank() ->
                        item.errorMessage
                    item.declaredSizeBytes != null ->
                        SentinelFormatters.formatBytes(item.declaredSizeBytes)
                    else -> null
                }
                if (subtitle != null) {
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            StatusPill(
                text = item.status.displayLabel,
                backgroundColor = bg,
                contentColor = fg
            )
        }

        val analysisId = item.analysisId
        val hasActionRow = (analysisId != null && (item.status == BatchItemStatus.COMPLETED || item.status == BatchItemStatus.PARTIAL)) ||
            (isBatchRunning && item.status == BatchItemStatus.QUEUED)

        if (hasActionRow) {
            Spacer(modifier = Modifier.height(4.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                item.verdict?.let { v ->
                    FriendlyVerdictPill(
                        verdict = v,
                        modifier = Modifier.align(Alignment.CenterVertically)
                    )
                }
                if (analysisId != null && (item.status == BatchItemStatus.COMPLETED || item.status == BatchItemStatus.PARTIAL)) {
                    TextButton(
                        onClick = { onOpenAnalysis(analysisId) },
                        modifier = Modifier.testTag("batch_open_item_${item.sequenceNo}")
                    ) {
                        Text("Open result")
                    }
                }
                if (isBatchRunning && item.status == BatchItemStatus.QUEUED) {
                    TextButton(
                        onClick = onSkip,
                        modifier = Modifier.testTag("batch_skip_item_${item.sequenceNo}")
                    ) {
                        Text("Skip")
                    }
                }
            }
        }
    }
}

@Composable
internal fun RecentBatchesCard(
    batches: List<BatchScanRecord>,
    onSelectBatch: (BatchScanRecord) -> Unit
) {
    if (batches.isEmpty()) return
    var expanded by remember { mutableStateOf(false) }

    ExpandableDetailsSection(
        title = "Recent batch checks (${batches.size})",
        subtitle = "Inspect previous multi-file runs or retry interrupted items",
        expanded = expanded,
        onToggle = { expanded = !expanded },
        toggleTestTag = "batch_history_toggle"
    ) {
        batches.take(5).forEachIndexed { idx, batch ->
            val (bg, fg) = batchStatusColors(batch.status)
            SentinelCard(
                onClick = { onSelectBatch(batch) },
                modifier = Modifier
                    .padding(vertical = 3.dp)
                    .testTag("batch_history_row_${batch.id}")
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = "${batch.totalCount} file(s) · ${SentinelCopy.friendlyDate(batch.startedAtUtcMs)}",
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Medium,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "${batch.completedCount} completed · ${batch.failedCount} failed · ${batch.flaggedCount} flagged",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    StatusPill(
                        text = batch.status.displayLabel,
                        backgroundColor = bg,
                        contentColor = fg
                    )
                }
            }
        }
    }
}

@Composable
private fun batchStatusColors(status: BatchScanStatus): Pair<androidx.compose.ui.graphics.Color, androidx.compose.ui.graphics.Color> {
    val colors = LocalSentinelColors.current
    return when (status) {
        BatchScanStatus.RUNNING -> colors.infoBg to colors.infoFg
        BatchScanStatus.COMPLETED -> colors.positiveBg to colors.positiveFg
        BatchScanStatus.PARTIAL, BatchScanStatus.INTERRUPTED -> colors.warningBg to colors.warningFg
        BatchScanStatus.FAILED -> colors.criticalBg to colors.criticalFg
        BatchScanStatus.CANCELLED -> colors.mutedBg to colors.mutedFg
    }
}

@Composable
private fun batchItemStatusColors(status: BatchItemStatus): Pair<androidx.compose.ui.graphics.Color, androidx.compose.ui.graphics.Color> {
    val colors = LocalSentinelColors.current
    return when (status) {
        BatchItemStatus.QUEUED -> colors.mutedBg to colors.mutedFg
        BatchItemStatus.SCANNING -> colors.infoBg to colors.infoFg
        BatchItemStatus.COMPLETED -> colors.positiveBg to colors.positiveFg
        BatchItemStatus.PARTIAL, BatchItemStatus.INTERRUPTED -> colors.warningBg to colors.warningFg
        BatchItemStatus.FAILED -> colors.criticalBg to colors.criticalFg
        BatchItemStatus.CANCELLED, BatchItemStatus.SKIPPED -> colors.mutedBg to colors.mutedFg
    }
}
