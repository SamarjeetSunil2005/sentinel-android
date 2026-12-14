package com.example.sentinel.feature.filesleuth

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.AdaptiveCardHeader
import com.example.sentinel.core.designsystem.CompactUpcomingRow
import com.example.sentinel.core.designsystem.FriendlyCapabilityPill
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.FriendlyVerdictPill
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.QuickActionRow
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileDeletionScope
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.engine.model.CapabilityState

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AnalyzeScreen(
    viewModel: FileSleuthViewModel,
    onOpenAnalysisDetail: (String) -> Unit,
    onOpenLinkCheck: () -> Unit = {},
    onOpenQrCheck: () -> Unit = onOpenLinkCheck,
    onOpenWatchlist: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    var pendingDeleteSample by remember { mutableStateOf<FileAnalysisRecord?>(null) }

    val openDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            viewModel.importFile(uri.toString())
        }
    }

    val openMultipleDocumentsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments()
    ) { uris: List<Uri> ->
        if (uris.isNotEmpty()) {
            viewModel.prepareBatchSelection(uris.map { it.toString() })
        }
    }

    LaunchedEffect(state.lastCompletedAnalysisId) {
        val completedId = state.lastCompletedAnalysisId
        if (completedId != null) {
            viewModel.consumeLastCompletedNavigation()
            onOpenAnalysisDetail(completedId)
        }
    }

    state.pendingBatchPlan?.let { plan ->
        BatchPreScanReviewDialog(
            plan = plan,
            onConfirmStart = { viewModel.startConfirmedBatch() },
            onDismiss = { viewModel.dismissBatchReview() }
        )
    }

    pendingDeleteSample?.let { record ->
        FileDeletionDialog(
            fileName = record.sample.firstOriginalName ?: "Unnamed file",
            hasTemporaryFile = !record.sample.storedPath.isNullOrBlank(),
            onDismiss = { pendingDeleteSample = null },
            onDeleteTemporaryOnly = {
                val id = record.sample.id
                pendingDeleteSample = null
                viewModel.deleteSampleWithScope(id, FileDeletionScope.TEMPORARY_FILE_ONLY)
            },
            onDeleteBothOrHistoryOnly = {
                val id = record.sample.id
                val scope = if (record.sample.storedPath.isNullOrBlank()) {
                    FileDeletionScope.ANALYSIS_HISTORY_ONLY
                } else {
                    FileDeletionScope.FILE_AND_HISTORY
                }
                pendingDeleteSample = null
                viewModel.deleteSampleWithScope(id, scope)
            },
            confirmAllTag = "confirm_delete_sample_button",
            confirmTempOnlyTag = "confirm_delete_temp_only_button"
        )
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("analyze_screen"),
        contentPadding = layout.screenPadding,
        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
    ) {
        // Header
        item {
            PageHeader(
                title = stringResource(R.string.scan_title),
                subtitle = stringResource(R.string.scan_subtitle)
            )
        }

        if (layout.useTwoColumnContent) {
            // Expanded tablet / desktop 2-column layout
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
                        PrimaryFileCheckCard(
                            importEnabled = state.activeImport == null && !state.isBatchExecuting,
                            onChooseFile = { openDocumentLauncher.launch(arrayOf("*/*")) },
                            onChooseMultipleFiles = { openMultipleDocumentsLauncher.launch(arrayOf("*/*")) }
                        )
                        state.activeImport?.let { progress ->
                            ActiveImportProgressCard(
                                progress = progress,
                                onCancel = { viewModel.cancelActiveImport() }
                            )
                        }
                        state.activeBatch?.let { batch ->
                            ActiveBatchQueueCard(
                                batch = batch,
                                activeItemProgress = state.activeBatchItemProgress,
                                isExecuting = state.isBatchExecuting,
                                onCancelCurrent = { viewModel.cancelCurrentBatchItem() },
                                onSkipItem = { viewModel.skipBatchItem(it) },
                                onCancelRemaining = { viewModel.cancelRemainingBatchItems() },
                                onRetryFailed = { viewModel.retryBatchFailedItems(it) },
                                onOpenAnalysis = onOpenAnalysisDetail,
                                onDismissFinished = { viewModel.dismissBatchSummary() }
                            )
                        }
                        state.errorMessage?.let { errorMsg ->
                            ErrorBannerCard(
                                message = errorMsg,
                                onDismiss = { viewModel.dismissBanner() }
                            )
                        }
                        state.statusBanner?.let { banner ->
                            StatusBannerCard(
                                message = banner,
                                onDismiss = { viewModel.dismissBanner() }
                            )
                        }
                        if (state.recentBatches.isNotEmpty() && state.activeBatch == null) {
                            RecentBatchesCard(
                                batches = state.recentBatches,
                                onSelectBatch = { viewModel.openBatchSummary(it.id) }
                            )
                        }
                        MoreChecksSection(
                            onOpenLinkCheck = onOpenLinkCheck,
                            onOpenQrCheck = onOpenQrCheck,
                            onOpenWatchlist = onOpenWatchlist
                        )
                    }

                    Column(
                        modifier = Modifier.weight(0.95f),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        SectionHeading(
                            title = if (state.analyses.isEmpty()) {
                                stringResource(R.string.scan_history_title)
                            } else {
                                "${stringResource(R.string.scan_history_title)} (${state.analyses.size})"
                            }
                        )
                        if (state.analyses.isEmpty()) {
                            FriendlyEmptyState(
                                icon = Icons.AutoMirrored.Filled.InsertDriveFile,
                                title = stringResource(R.string.scan_history_empty_title),
                                body = stringResource(R.string.scan_history_empty_body)
                            )
                        } else {
                            state.analyses.forEach { record ->
                                FileCheckSummaryCard(
                                    record = record,
                                    onClick = { onOpenAnalysisDetail(record.id) },
                                    onRequestDelete = { pendingDeleteSample = record }
                                )
                            }
                        }
                    }
                }
            }
        } else {
            // Compact & Medium single-column layout
            item {
                PrimaryFileCheckCard(
                    importEnabled = state.activeImport == null && !state.isBatchExecuting,
                    onChooseFile = { openDocumentLauncher.launch(arrayOf("*/*")) },
                    onChooseMultipleFiles = { openMultipleDocumentsLauncher.launch(arrayOf("*/*")) }
                )
            }

            state.activeImport?.let { progress ->
                item {
                    ActiveImportProgressCard(
                        progress = progress,
                        onCancel = { viewModel.cancelActiveImport() }
                    )
                }
            }

            state.activeBatch?.let { batch ->
                item {
                    ActiveBatchQueueCard(
                        batch = batch,
                        activeItemProgress = state.activeBatchItemProgress,
                        isExecuting = state.isBatchExecuting,
                        onCancelCurrent = { viewModel.cancelCurrentBatchItem() },
                        onSkipItem = { viewModel.skipBatchItem(it) },
                        onCancelRemaining = { viewModel.cancelRemainingBatchItems() },
                        onRetryFailed = { viewModel.retryBatchFailedItems(it) },
                        onOpenAnalysis = onOpenAnalysisDetail,
                        onDismissFinished = { viewModel.dismissBatchSummary() }
                    )
                }
            }

            state.errorMessage?.let { errorMsg ->
                item {
                    ErrorBannerCard(
                        message = errorMsg,
                        onDismiss = { viewModel.dismissBanner() }
                    )
                }
            }

            state.statusBanner?.let { banner ->
                item {
                    StatusBannerCard(
                        message = banner,
                        onDismiss = { viewModel.dismissBanner() }
                    )
                }
            }

            if (state.recentBatches.isNotEmpty() && state.activeBatch == null) {
                item {
                    RecentBatchesCard(
                        batches = state.recentBatches,
                        onSelectBatch = { viewModel.openBatchSummary(it.id) }
                    )
                }
            }

            item {
                SectionHeading(
                    title = if (state.analyses.isEmpty()) {
                        stringResource(R.string.scan_history_title)
                    } else {
                        "${stringResource(R.string.scan_history_title)} (${state.analyses.size})"
                    }
                )
            }

            if (state.analyses.isEmpty()) {
                item {
                    FriendlyEmptyState(
                        icon = Icons.AutoMirrored.Filled.InsertDriveFile,
                        title = stringResource(R.string.scan_history_empty_title),
                        body = stringResource(R.string.scan_history_empty_body)
                    )
                }
            } else {
                items(state.analyses, key = { it.id }) { record ->
                    FileCheckSummaryCard(
                        record = record,
                        onClick = { onOpenAnalysisDetail(record.id) },
                        onRequestDelete = { pendingDeleteSample = record }
                    )
                }
            }

            item {
                MoreChecksSection(
                    onOpenLinkCheck = onOpenLinkCheck,
                    onOpenQrCheck = onOpenQrCheck,
                    onOpenWatchlist = onOpenWatchlist
                )
            }
        }
    }
}

@Composable
private fun PrimaryFileCheckCard(
    importEnabled: Boolean,
    onChooseFile: () -> Unit,
    onChooseMultipleFiles: () -> Unit
) {
    SentinelCard {
        AdaptiveCardHeader(
            icon = Icons.Filled.Description,
            title = stringResource(R.string.scan_file_title),
            iconContainerColor = MaterialTheme.colorScheme.primaryContainer,
            iconTint = MaterialTheme.colorScheme.primary,
            trailingBadge = { FriendlyCapabilityPill(state = CapabilityState.AVAILABLE) }
        )

        Spacer(modifier = Modifier.height(10.dp))

        Text(
            text = stringResource(R.string.scan_file_desc),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface
        )

        Spacer(modifier = Modifier.height(4.dp))

        Text(
            text = stringResource(R.string.scan_file_scope),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Spacer(modifier = Modifier.height(16.dp))

        Button(
            onClick = onChooseFile,
            enabled = importEnabled,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("pick_file_button")
        ) {
            Icon(
                imageVector = Icons.Filled.FileOpen,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(stringResource(R.string.scan_file_cta))
        }

        Spacer(modifier = Modifier.height(8.dp))

        OutlinedButton(
            onClick = onChooseMultipleFiles,
            enabled = importEnabled,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("pick_multiple_files_button")
        ) {
            Text("Check multiple files (up to 20)")
        }

        Spacer(modifier = Modifier.height(12.dp))

        InformationalNotice(
            text = stringResource(R.string.scan_file_privacy_note),
            icon = Icons.Filled.Lock
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ActiveImportProgressCard(
    progress: ImportProgress,
    onCancel: () -> Unit
) {
    SentinelCard(
        containerColor = MaterialTheme.colorScheme.surfaceVariant,
        modifier = Modifier.testTag("active_import_card")
    ) {
        Text(
            text = progress.stageLabel,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(10.dp))
        val knownTotal = progress.totalBytesKnown
        if (knownTotal != null && knownTotal > 0L) {
            val fraction = (progress.bytesProcessed.toFloat() / knownTotal.toFloat()).coerceIn(0f, 1f)
            LinearProgressIndicator(
                progress = { fraction },
                modifier = Modifier.fillMaxWidth()
            )
        } else {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }
        Spacer(modifier = Modifier.height(10.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            val bytesLabel = if (knownTotal != null && knownTotal > 0L) {
                "${SentinelFormatters.formatBytes(progress.bytesProcessed)} of ${SentinelFormatters.formatBytes(knownTotal)}"
            } else {
                SentinelFormatters.formatBytes(progress.bytesProcessed)
            }
            Text(
                text = bytesLabel,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
            OutlinedButton(
                onClick = onCancel,
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                modifier = Modifier
                    .align(Alignment.CenterVertically)
                    .testTag("cancel_import_button")
            ) {
                Text(stringResource(R.string.scan_cancel))
            }
        }
    }
}

@Composable
private fun ErrorBannerCard(
    message: String,
    onDismiss: () -> Unit
) {
    val semanticColors = LocalSentinelColors.current
    SentinelCard(
        containerColor = semanticColors.criticalBg,
        borderColor = semanticColors.criticalFg.copy(alpha = 0.25f),
        modifier = Modifier.testTag("filesleuth_error_banner")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Warning,
                    contentDescription = "Error",
                    tint = semanticColors.criticalFg,
                    modifier = Modifier.size(20.dp)
                )
                Text(
                    text = message,
                    style = MaterialTheme.typography.bodyMedium,
                    color = semanticColors.criticalFg
                )
            }
            IconButton(
                onClick = onDismiss,
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Close,
                    contentDescription = "Dismiss error",
                    tint = semanticColors.criticalFg
                )
            }
        }
    }
}

@Composable
private fun StatusBannerCard(
    message: String,
    onDismiss: () -> Unit
) {
    val semanticColors = LocalSentinelColors.current
    SentinelCard(
        containerColor = semanticColors.infoBg,
        borderColor = semanticColors.infoFg.copy(alpha = 0.22f),
        modifier = Modifier.testTag("filesleuth_status_banner")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = semanticColors.infoFg,
                modifier = Modifier.weight(1f)
            )
            IconButton(
                onClick = onDismiss,
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Close,
                    contentDescription = "Dismiss notice",
                    tint = semanticColors.infoFg
                )
            }
        }
    }
}

@Composable
private fun MoreChecksSection(
    onOpenLinkCheck: () -> Unit,
    onOpenQrCheck: () -> Unit,
    onOpenWatchlist: () -> Unit = {}
) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.scan_more_checks_title))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            QuickActionRow(
                icon = Icons.Filled.Link,
                title = stringResource(R.string.scan_link_title),
                description = stringResource(R.string.scan_link_desc),
                badge = stringResource(R.string.status_ready),
                onClick = onOpenLinkCheck,
                modifier = Modifier.testTag("scan_open_link_check_row")
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            QuickActionRow(
                icon = Icons.Filled.QrCodeScanner,
                title = stringResource(R.string.scan_qr_title),
                description = stringResource(R.string.scan_qr_desc),
                badge = stringResource(R.string.status_ready),
                onClick = onOpenQrCheck,
                modifier = Modifier.testTag("scan_open_qr_check_row")
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            QuickActionRow(
                icon = Icons.Filled.VerifiedUser,
                title = "File integrity watchlist",
                description = "Manually re-verify saved file SHA-256 baselines",
                badge = stringResource(R.string.status_ready),
                onClick = onOpenWatchlist,
                modifier = Modifier.testTag("scan_open_watchlist_row")
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FileCheckSummaryCard(
    record: FileAnalysisRecord,
    onClick: () -> Unit,
    onRequestDelete: () -> Unit
) {
    SentinelCard(
        onClick = onClick,
        modifier = Modifier.testTag("analysis_card_${record.id}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.weight(1f),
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
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "${SentinelCopy.layeredFileTypeTitle(record.effectiveLayeredClassification())} · ${
                            SentinelFormatters.formatBytes(record.sample.sizeBytes)
                        }",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
            IconButton(
                onClick = onRequestDelete,
                modifier = Modifier
                    .size(48.dp)
                    .testTag("delete_analysis_${record.id}")
            ) {
                Icon(
                    imageVector = Icons.Filled.DeleteOutline,
                    contentDescription = "Remove file",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.align(Alignment.CenterVertically)
            ) {
                FriendlyVerdictPill(verdict = record.verdict)
                if (record.sample.storedPath.isNullOrBlank()) {
                    val semanticColors = LocalSentinelColors.current
                    StatusPill(
                        text = "History only",
                        backgroundColor = semanticColors.mutedBg,
                        contentColor = semanticColors.mutedFg
                    )
                }
            }
            Text(
                text = SentinelCopy.friendlyDate(record.completedAtUtcMs ?: record.startedAtUtcMs),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
        }
    }
}

@Composable
internal fun FileDeletionDialog(
    fileName: String,
    hasTemporaryFile: Boolean,
    onDismiss: () -> Unit,
    onDeleteTemporaryOnly: () -> Unit,
    onDeleteBothOrHistoryOnly: () -> Unit,
    confirmAllTag: String,
    confirmTempOnlyTag: String
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                text = if (hasTemporaryFile) {
                    stringResource(R.string.result_delete_title)
                } else {
                    stringResource(R.string.result_delete_history_only_title)
                }
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = fileName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = if (hasTemporaryFile) {
                        stringResource(R.string.result_delete_body)
                    } else {
                        stringResource(R.string.result_delete_history_only_body)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (hasTemporaryFile) {
                    OutlinedButton(
                        onClick = onDeleteTemporaryOnly,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag(confirmTempOnlyTag)
                    ) {
                        Text(stringResource(R.string.result_delete_temp_only))
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = onDeleteBothOrHistoryOnly,
                modifier = Modifier.testTag(confirmAllTag)
            ) {
                Text(
                    text = if (hasTemporaryFile) {
                        stringResource(R.string.result_delete_confirm)
                    } else {
                        stringResource(R.string.result_delete_history_confirm)
                    },
                    color = MaterialTheme.colorScheme.error
                )
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        }
    )
}
