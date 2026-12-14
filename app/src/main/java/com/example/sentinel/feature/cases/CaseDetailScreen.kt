package com.example.sentinel.feature.cases

import android.content.Intent
import android.net.Uri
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.cases.CaseDetailRecord
import com.example.sentinel.engine.cases.CaseExportFormat
import com.example.sentinel.engine.cases.CaseItemKind
import com.example.sentinel.engine.cases.CaseItemRecord
import com.example.sentinel.engine.cases.CaseLifecycleValidator
import com.example.sentinel.engine.cases.CaseNoteRecord
import com.example.sentinel.engine.cases.displayLabel
import com.example.sentinel.engine.model.CaseStatus
import com.example.sentinel.engine.model.Severity

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun CaseDetailScreen(
    caseId: String,
    viewModel: CaseDetailViewModel,
    onNavigateBack: () -> Unit,
    onOpenFileAnalysis: (String) -> Unit = {},
    onOpenUrlScan: (String) -> Unit = {},
    onOpenDeviceAudit: () -> Unit = {},
    onOpenNetwork: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val context = LocalContext.current

    var noteDraft by remember { mutableStateOf("") }
    var correctingNote by remember { mutableStateOf<CaseNoteRecord?>(null) }
    var showSupersededNotes by remember { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf(false) }
    var showEditDialog by remember { mutableStateOf(false) }

    LaunchedEffect(caseId) {
        viewModel.loadCase(caseId)
    }

    LaunchedEffect(state.deleted) {
        if (state.deleted) {
            onNavigateBack()
        }
    }

    if (showDeleteConfirm && state.detail != null) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            modifier = Modifier.testTag("delete_case_dialog"),
            title = { Text("Delete investigation case?") },
            text = {
                Text(
                    "This removes the case, its links, and its investigator notes. " +
                        "Original file analyses, link checks, device audits, and network logs are NOT deleted."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteConfirm = false
                        viewModel.deleteCase()
                    },
                    modifier = Modifier.testTag("confirm_delete_case_button")
                ) {
                    Text("Delete case")
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    if (showEditDialog && state.detail != null) {
        val current = state.detail!!.summary
        var editTitle by remember(current.title) { mutableStateOf(current.title) }
        var editSummary by remember(current.summary) { mutableStateOf(current.summary.orEmpty()) }
        var editSeverity by remember(current.severity) { mutableStateOf(current.severity) }

        AlertDialog(
            onDismissRequest = { showEditDialog = false },
            modifier = Modifier.testTag("edit_case_dialog"),
            title = { Text("Edit case details") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = editTitle,
                        onValueChange = { editTitle = it.take(120) },
                        label = { Text("Title") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = editSummary,
                        onValueChange = { editSummary = it.take(500) },
                        label = { Text("Summary") },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth()
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL).forEach { sev ->
                            FilterChip(
                                selected = editSeverity == sev,
                                onClick = { editSeverity = sev },
                                label = { Text(sev.name.lowercase().replaceFirstChar { it.uppercase() }) }
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showEditDialog = false
                        viewModel.updateDetails(editTitle, editSeverity, editSummary)
                    },
                    enabled = editTitle.trim().isNotEmpty()
                ) {
                    Text("Save")
                }
            },
            dismissButton = {
                TextButton(onClick = { showEditDialog = false }) {
                    Text("Cancel")
                }
            }
        )
    }

    Scaffold(
        modifier = modifier.fillMaxSize().testTag("case_detail_screen"),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = state.detail?.summary?.title ?: "Investigation case",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background,
                    scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer
                ),
                navigationIcon = {
                    IconButton(
                        onClick = onNavigateBack,
                        modifier = Modifier.testTag("case_detail_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back"
                        )
                    }
                },
                actions = {
                    if (state.detail != null) {
                        IconButton(
                            onClick = { showEditDialog = true },
                            modifier = Modifier.testTag("case_detail_edit_button")
                        ) {
                            Icon(imageVector = Icons.Filled.Edit, contentDescription = "Edit case")
                        }
                        IconButton(
                            onClick = { showDeleteConfirm = true },
                            modifier = Modifier.testTag("case_detail_delete_button")
                        ) {
                            Icon(imageVector = Icons.Filled.DeleteOutline, contentDescription = "Delete case")
                        }
                    }
                }
            )
        }
    ) { innerPadding ->
        val detail = state.detail
        if (detail == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
                    .padding(layout.horizontalPadding)
            ) {
                FriendlyEmptyState(
                    icon = Icons.Filled.FolderOpen,
                    title = "Case unavailable",
                    body = "This investigation case could not be found or was deleted.",
                    actionLabel = "Go back",
                    onAction = onNavigateBack
                )
            }
            return@Scaffold
        }

        val visibleNotes = remember(detail.notes, showSupersededNotes) {
            if (showSupersededNotes) detail.notes else detail.activeNotes
        }
        val supersededCount = remember(detail.notes) {
            detail.notes.count { it.isSuperseded }
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .testTag("case_detail_list"),
            contentPadding = PaddingValues(
                start = layout.horizontalPadding,
                end = layout.horizontalPadding,
                top = 8.dp,
                bottom = layout.verticalPadding
            ),
            verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
        ) {
            state.statusBanner?.let { banner ->
                item {
                    InformationalNotice(
                        text = banner,
                        modifier = Modifier.testTag("case_status_banner")
                    )
                }
            }
            state.errorMessage?.let { err ->
                item {
                    SentinelCard(containerColor = colors.criticalBg) {
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.criticalFg,
                            modifier = Modifier.testTag("case_error_banner")
                        )
                    }
                }
            }

            // Overview & Status Transition Controls
            item {
                CaseOverviewCard(
                    detail = detail,
                    onChangeStatus = viewModel::updateStatus
                )
            }

            // Attached Evidence Section
            item {
                SectionHeading(title = "Attached evidence (${detail.items.size})")
            }
            if (detail.items.isEmpty()) {
                item {
                    SentinelCard {
                        Text(
                            text = "No evidence attached yet. Open any file check, link check, device audit, or network observation and tap \"Add to case\".",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            } else {
                items(detail.items, key = { it.id }) { item ->
                    CaseEvidenceItemCard(
                        item = item,
                        onOpenLiveRecord = {
                            when (item.itemKind) {
                                CaseItemKind.FILE_ANALYSIS -> onOpenFileAnalysis(item.itemId)
                                CaseItemKind.URL_SCAN -> onOpenUrlScan(item.itemId)
                                CaseItemKind.DEVICE_AUDIT -> onOpenDeviceAudit()
                                CaseItemKind.DNS_OBSERVATION -> onOpenNetwork()
                                CaseItemKind.SECURITY_EVENT -> Unit
                            }
                        },
                        onRemoveFromCase = { viewModel.removeItem(item.id) }
                    )
                }
            }

            // Append-Only Notes Section
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    SectionHeading(title = "Investigator notes (${detail.activeNotes.size})")
                    if (supersededCount > 0) {
                        TextButton(
                            onClick = { showSupersededNotes = !showSupersededNotes },
                            modifier = Modifier.testTag("toggle_superseded_notes_button")
                        ) {
                            Text(
                                if (showSupersededNotes) "Hide history"
                                else "Show $supersededCount superseded"
                            )
                        }
                    }
                }
            }

            item {
                SentinelCard(modifier = Modifier.testTag("case_note_composer_card")) {
                    correctingNote?.let { target ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Writing correction for Note #${target.id}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary
                            )
                            TextButton(onClick = { correctingNote = null }) {
                                Text("Cancel")
                            }
                        }
                    }
                    OutlinedTextField(
                        value = noteDraft,
                        onValueChange = { noteDraft = it.take(4_000) },
                        label = {
                            Text(
                                if (correctingNote == null) "Add an investigator note"
                                else "Enter corrected note"
                            )
                        },
                        minLines = 2,
                        maxLines = 5,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("case_note_input")
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Notes are append-only to preserve investigation history.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.weight(1f).padding(end = 8.dp)
                        )
                        Button(
                            onClick = {
                                val text = noteDraft.trim()
                                if (text.isNotEmpty()) {
                                    viewModel.appendNote(text, correctingNote?.id)
                                    noteDraft = ""
                                    correctingNote = null
                                }
                            },
                            enabled = noteDraft.trim().isNotEmpty() && !state.isBusy,
                            modifier = Modifier.testTag("save_case_note_button")
                        ) {
                            Icon(imageVector = Icons.Filled.Add, contentDescription = null)
                            Spacer(modifier = Modifier.width(4.dp))
                            Text(if (correctingNote == null) "Add note" else "Save correction")
                        }
                    }
                }
            }

            items(visibleNotes, key = { "note_${it.id}" }) { note ->
                CaseNoteCard(
                    note = note,
                    onCorrect = {
                        correctingNote = note
                        noteDraft = note.body
                    }
                )
            }

            // Report Export Section
            item {
                SectionHeading(title = "Export case report")
                Spacer(modifier = Modifier.height(6.dp))
                SentinelCard(modifier = Modifier.testTag("case_export_card")) {
                    Text(
                        text = "Generate a redacted local report containing immutable evidence snapshots and note history. Raw file bytes and URL credentials are never included.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        CaseExportFormat.entries.forEach { format ->
                            OutlinedButton(
                                onClick = { viewModel.exportReport(format) },
                                enabled = !state.isBusy,
                                modifier = Modifier.testTag("export_case_${format.name.lowercase()}_button")
                            ) {
                                Icon(imageVector = Icons.Filled.Description, contentDescription = null)
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(format.displayLabel)
                            }
                        }
                    }

                    state.lastExport?.let { exported ->
                        Spacer(modifier = Modifier.height(6.dp))
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Spacer(modifier = Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    text = exported.fileName,
                                    style = MaterialTheme.typography.labelMedium,
                                    fontWeight = FontWeight.Medium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Text(
                                    text = "${exported.format.displayLabel} · ${exported.content.length} chars",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (exported.shareUriString != null) {
                                Button(
                                    onClick = {
                                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                            type = exported.format.mimeType
                                            putExtra(Intent.EXTRA_STREAM, Uri.parse(exported.shareUriString))
                                            putExtra(Intent.EXTRA_SUBJECT, "SENTINEL Case Report: ${detail.summary.title}")
                                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                        }
                                        runCatching {
                                            context.startActivity(Intent.createChooser(shareIntent, "Share case report"))
                                        }
                                    },
                                    modifier = Modifier.testTag("share_exported_case_button")
                                ) {
                                    Icon(imageVector = Icons.Filled.Share, contentDescription = null)
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("Share")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CaseOverviewCard(
    detail: CaseDetailRecord,
    onChangeStatus: (CaseStatus) -> Unit
) {
    val colors = LocalSentinelColors.current
    val summary = detail.summary
    val allowedNext = remember(summary.status) {
        CaseLifecycleValidator.allowedNextStatuses(summary.status)
    }

    SentinelCard(modifier = Modifier.testTag("case_overview_card")) {
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            StatusPill(
                text = summary.status.displayLabel(),
                backgroundColor = when (summary.status) {
                    CaseStatus.OPEN -> colors.infoBg
                    CaseStatus.IN_PROGRESS -> colors.warningBg
                    CaseStatus.CLOSED, CaseStatus.ARCHIVED -> colors.mutedBg
                },
                contentColor = when (summary.status) {
                    CaseStatus.OPEN -> colors.infoFg
                    CaseStatus.IN_PROGRESS -> colors.warningFg
                    CaseStatus.CLOSED, CaseStatus.ARCHIVED -> colors.mutedFg
                },
                modifier = Modifier.testTag("case_status_pill")
            )
            StatusPill(
                text = "Priority: ${summary.severity.name.lowercase().replaceFirstChar { it.uppercase() }}",
                backgroundColor = colors.mutedBg,
                contentColor = colors.mutedFg
            )
        }

        summary.summary?.takeIf { it.isNotBlank() }?.let { text ->
            Text(
                text = text,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }

        Text(
            text = "Updated ${SentinelCopy.friendlyDate(summary.updatedAtUtcMs)}" +
                (detail.closedAtUtcMs?.let { " · Closed ${SentinelCopy.friendlyDate(it)}" }.orEmpty()),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "Update status",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listOf(CaseStatus.OPEN, CaseStatus.IN_PROGRESS, CaseStatus.CLOSED, CaseStatus.ARCHIVED)
                .filter { it == summary.status || it in allowedNext }
                .forEach { target ->
                    FilterChip(
                        selected = target == summary.status,
                        onClick = {
                            if (target != summary.status) onChangeStatus(target)
                        },
                        label = { Text(target.displayLabel()) },
                        modifier = Modifier.testTag("case_status_chip_${target.name.lowercase()}")
                    )
                }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CaseEvidenceItemCard(
    item: CaseItemRecord,
    onOpenLiveRecord: () -> Unit,
    onRemoveFromCase: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val snap = item.snapshot
    var expanded by remember(item.id) { mutableStateOf(false) }

    SentinelCard(modifier = Modifier.testTag("case_evidence_item_${item.id}")) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = snap.title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            StatusPill(
                text = snap.verdictLabel,
                backgroundColor = colors.mutedBg,
                contentColor = colors.mutedFg
            )
        }

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            StatusPill(
                text = item.itemKind.displayLabel,
                backgroundColor = colors.infoBg,
                contentColor = colors.infoFg
            )
            if (!item.sourceStillExists) {
                StatusPill(
                    text = "Snapshot only · Original removed",
                    backgroundColor = colors.warningBg,
                    contentColor = colors.warningFg,
                    modifier = Modifier.testTag("case_item_snapshot_only_${item.id}")
                )
            }
        }

        if (snap.summaryText.isNotBlank()) {
            Text(
                text = snap.summaryText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (snap.metadata.isNotEmpty()) {
            ExpandableDetailsSection(
                title = "Snapshot metadata (${snap.metadata.size})",
                subtitle = "Redacted fields captured when attached",
                expanded = expanded,
                onToggle = { expanded = !expanded },
                toggleTestTag = "case_item_details_toggle_${item.id}"
            ) {
                snap.metadata.forEach { (k, v) ->
                    KeyValueLine(label = k, value = v)
                }
            }
        }

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            if (item.sourceStillExists && item.itemKind != CaseItemKind.SECURITY_EVENT) {
                TextButton(
                    onClick = onOpenLiveRecord,
                    modifier = Modifier.testTag("case_item_open_${item.id}")
                ) {
                    Text("Open original")
                }
            }
            TextButton(
                onClick = onRemoveFromCase,
                modifier = Modifier.testTag("case_item_remove_${item.id}")
            ) {
                Text("Remove from case")
            }
        }
    }
}

@Composable
private fun CaseNoteCard(
    note: CaseNoteRecord,
    onCorrect: () -> Unit
) {
    val colors = LocalSentinelColors.current
    SentinelCard(modifier = Modifier.testTag("case_note_${note.id}")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = buildString {
                    append("Note #${note.id} · ${SentinelCopy.friendlyDate(note.createdAtUtcMs)}")
                    note.supersedesNoteId?.let { append(" · Correction for #$it") }
                },
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(1f)
            )
            if (note.isSuperseded) {
                StatusPill(
                    text = "Superseded",
                    backgroundColor = colors.mutedBg,
                    contentColor = colors.mutedFg
                )
            } else {
                TextButton(
                    onClick = onCorrect,
                    modifier = Modifier.testTag("correct_note_${note.id}")
                ) {
                    Text("Correct")
                }
            }
        }
        Text(
            text = note.body,
            style = MaterialTheme.typography.bodyMedium,
            color = if (note.isSuperseded) {
                MaterialTheme.colorScheme.onSurfaceVariant
            } else {
                MaterialTheme.colorScheme.onSurface
            },
            textDecoration = if (note.isSuperseded) TextDecoration.LineThrough else TextDecoration.None
        )
    }
}
