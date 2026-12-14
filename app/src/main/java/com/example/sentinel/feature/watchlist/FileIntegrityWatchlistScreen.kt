package com.example.sentinel.feature.watchlist

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.file.WatchlistComparator
import com.example.sentinel.engine.file.WatchlistEntryRecord
import com.example.sentinel.engine.file.WatchlistOutcome

/**
 * File Integrity Watchlist (Wave 5 / F3).
 *
 * Manual on-demand SHA-256 re-verification tool:
 * - Stores ONLY cryptographic baseline SHA-256 + metadata (never copies file bytes).
 * - Clearly states that verification happens only when the user taps Verify (no background file watcher).
 * - Clearly explains that changed bytes indicate modification, NOT necessarily malware.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun FileIntegrityWatchlistScreen(
    viewModel: WatchlistViewModel,
    onNavigateBack: () -> Unit,
    onOpenAnalysisDetail: (String) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    val semanticColors = LocalSentinelColors.current

    var pendingVerifyEntryId by remember { mutableStateOf<String?>(null) }
    var pendingDeleteEntry by remember { mutableStateOf<WatchlistEntryRecord?>(null) }

    val addBaselinePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            viewModel.addFromUri(uri.toString())
        }
    }

    val verifyFilePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        val entryId = pendingVerifyEntryId
        pendingVerifyEntryId = null
        if (uri != null && !entryId.isNullOrBlank()) {
            viewModel.verifyEntry(entryId = entryId, sourceUriOverride = uri.toString())
        }
    }

    pendingDeleteEntry?.let { entry ->
        AlertDialog(
            onDismissRequest = { pendingDeleteEntry = null },
            title = { Text("Remove from integrity watchlist?") },
            text = {
                Text(
                    "Remove the saved SHA-256 baseline and verification history for \"${entry.label}\"? " +
                        "Your original file on the device is not affected."
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        viewModel.deleteEntry(entry.id)
                        pendingDeleteEntry = null
                    },
                    modifier = Modifier.testTag("watchlist_confirm_delete_button")
                ) {
                    Text("Remove", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingDeleteEntry = null }) {
                    Text("Cancel")
                }
            }
        )
    }

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("watchlist_screen"),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.navigationBars,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "File integrity watchlist",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                },
                navigationIcon = {
                    IconButton(
                        onClick = onNavigateBack,
                        modifier = Modifier
                            .size(48.dp)
                            .testTag("watchlist_back_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back"
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer
                )
            )
        }
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .testTag("watchlist_list"),
            contentPadding = PaddingValues(
                horizontal = layout.horizontalPadding,
                vertical = 12.dp
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                SentinelCard(modifier = Modifier.testTag("watchlist_header_card")) {
                    Text(
                        text = "Manual SHA-256 baseline check",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Sentinel checks files only when you tap Verify — it does not run background file monitoring. Only the SHA-256 hash and file metadata are saved; raw file bytes are never stored.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    InformationalNotice(
                        text = "Matching hashes confirm the file bytes are identical. Changed bytes mean the file was modified, not necessarily that it is malicious."
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Button(
                        onClick = { addBaselinePicker.launch(arrayOf("*/*")) },
                        enabled = !state.isAdding && state.verifyingEntryId == null,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("watchlist_add_file_button")
                    ) {
                        if (state.isAdding) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Computing SHA-256…")
                        } else {
                            Icon(
                                imageVector = Icons.Filled.Add,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Add file baseline")
                        }
                    }
                }
            }

            state.errorBanner?.let { errorMsg ->
                item {
                    SentinelCard(
                        containerColor = semanticColors.criticalBg,
                        modifier = Modifier.testTag("watchlist_error_banner")
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = errorMsg,
                                style = MaterialTheme.typography.bodyMedium,
                                color = semanticColors.criticalFg,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = { viewModel.dismissBanner() },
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
            }

            state.statusBanner?.let { banner ->
                item {
                    SentinelCard(
                        containerColor = semanticColors.infoBg,
                        modifier = Modifier.testTag("watchlist_status_banner")
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = banner,
                                style = MaterialTheme.typography.bodyMedium,
                                color = semanticColors.infoFg,
                                modifier = Modifier.weight(1f)
                            )
                            IconButton(
                                onClick = { viewModel.dismissBanner() },
                                modifier = Modifier.size(48.dp)
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Close,
                                    contentDescription = "Dismiss status",
                                    tint = semanticColors.infoFg
                                )
                            }
                        }
                    }
                }
            }

            if (state.entries.isEmpty()) {
                item {
                    FriendlyEmptyState(
                        icon = Icons.Filled.VerifiedUser,
                        title = "No files on your watchlist yet",
                        body = "Add a file baseline here or from any File Check result to compare its SHA-256 fingerprint later on demand."
                    )
                }
            } else {
                items(state.entries, key = { it.id }) { entry ->
                    WatchlistEntryCard(
                        entry = entry,
                        isVerifying = state.verifyingEntryId == entry.id,
                        anyBusy = state.isAdding || state.verifyingEntryId != null,
                        onVerifyStoredUri = {
                            if (!entry.sourceUriString.isNullOrBlank()) {
                                viewModel.verifyEntry(entry.id)
                            } else {
                                pendingVerifyEntryId = entry.id
                                verifyFilePicker.launch(arrayOf("*/*"))
                            }
                        },
                        onPickFileToCompare = {
                            pendingVerifyEntryId = entry.id
                            verifyFilePicker.launch(arrayOf("*/*"))
                        },
                        onCancelVerify = { viewModel.cancelActiveVerification() },
                        onOpenSourceAnalysis = entry.sourceAnalysisId?.let { id ->
                            { onOpenAnalysisDetail(id) }
                        },
                        onRequestDelete = { pendingDeleteEntry = entry }
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun WatchlistEntryCard(
    entry: WatchlistEntryRecord,
    isVerifying: Boolean,
    anyBusy: Boolean,
    onVerifyStoredUri: () -> Unit,
    onPickFileToCompare: () -> Unit,
    onCancelVerify: () -> Unit,
    onOpenSourceAnalysis: (() -> Unit)?,
    onRequestDelete: () -> Unit
) {
    val semanticColors = LocalSentinelColors.current
    var expanded by remember(entry.id) { mutableStateOf(false) }

    val (pillBg, pillFg) = when (entry.lastOutcome) {
        WatchlistOutcome.UNCHANGED -> semanticColors.positiveBg to semanticColors.positiveFg
        WatchlistOutcome.CHANGED -> semanticColors.warningBg to semanticColors.warningFg
        WatchlistOutcome.UNABLE_TO_COMPARE -> semanticColors.criticalBg to semanticColors.criticalFg
        WatchlistOutcome.BASELINE_ONLY -> semanticColors.mutedBg to semanticColors.mutedFg
    }

    SentinelCard(modifier = Modifier.testTag("watchlist_entry_${entry.id}")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = entry.label,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "${entry.detectedType} · ${SentinelFormatters.formatBytes(entry.baselineSizeBytes)}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            IconButton(
                onClick = onRequestDelete,
                enabled = !isVerifying,
                modifier = Modifier
                    .size(48.dp)
                    .testTag("watchlist_delete_${entry.id}")
            ) {
                Icon(
                    imageVector = Icons.Filled.DeleteOutline,
                    contentDescription = "Remove watchlist entry",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            StatusPill(
                text = entry.lastOutcome.displayLabel,
                backgroundColor = pillBg,
                contentColor = pillFg,
                modifier = Modifier.testTag("watchlist_outcome_${entry.id}")
            )
            val dateText = if (entry.lastVerifiedAtUtcMs != null) {
                "Verified ${SentinelCopy.friendlyDate(entry.lastVerifiedAtUtcMs)}"
            } else {
                "Saved ${SentinelCopy.friendlyDate(entry.createdAtUtcMs)}"
            }
            Text(
                text = dateText,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
        }

        val latest = entry.recentVerifications.firstOrNull()
        if (latest != null && latest.outcome == WatchlistOutcome.CHANGED) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Bytes differ from saved baseline (${WatchlistComparator.formatSizeDelta(latest.sizeDeltaBytes ?: 0L)}). Modification alone does not mean the file is malicious.",
                style = MaterialTheme.typography.bodySmall,
                color = semanticColors.warningFg
            )
        } else if (latest != null && latest.outcome == WatchlistOutcome.UNABLE_TO_COMPARE && !latest.failureReason.isNullOrBlank()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = latest.failureReason,
                style = MaterialTheme.typography.bodySmall,
                color = semanticColors.criticalFg
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (isVerifying) {
                OutlinedButton(
                    onClick = onCancelVerify,
                    modifier = Modifier.testTag("watchlist_cancel_verify_${entry.id}")
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("Cancel check")
                }
            } else {
                Button(
                    onClick = onVerifyStoredUri,
                    enabled = !anyBusy,
                    modifier = Modifier.testTag("watchlist_verify_${entry.id}")
                ) {
                    Icon(
                        imageVector = Icons.Filled.VerifiedUser,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(if (entry.sourceUriString.isNullOrBlank()) "Pick & verify" else "Verify again")
                }
                if (!entry.sourceUriString.isNullOrBlank()) {
                    OutlinedButton(
                        onClick = onPickFileToCompare,
                        enabled = !anyBusy,
                        modifier = Modifier.testTag("watchlist_pick_verify_${entry.id}")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.FileOpen,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Pick file")
                    }
                }
            }
            if (onOpenSourceAnalysis != null) {
                TextButton(
                    onClick = onOpenSourceAnalysis,
                    modifier = Modifier.testTag("watchlist_open_analysis_${entry.id}")
                ) {
                    Text("View scan")
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        ExpandableDetailsSection(
            title = "Baseline hash & verification history",
            subtitle = "${entry.recentVerifications.size} verification(s) recorded",
            expanded = expanded,
            onToggle = { expanded = !expanded },
            toggleTestTag = "watchlist_expand_${entry.id}"
        ) {
            Text(
                text = "Baseline SHA-256",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = entry.baselineSha256,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            KeyValueLine(
                label = "Baseline size",
                value = "${SentinelFormatters.formatBytes(entry.baselineSizeBytes)} (${entry.baselineSizeBytes} B)"
            )
            KeyValueLine(
                label = "Baseline saved",
                value = SentinelCopy.friendlyDate(entry.createdAtUtcMs)
            )
            if (entry.recentVerifications.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Verification history",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(6.dp))
                entry.recentVerifications.forEach { v ->
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = v.outcome.displayLabel,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = SentinelCopy.friendlyDate(v.verifiedAtUtcMs),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (!v.observedSha256.isNullOrBlank()) {
                            Text(
                                text = "Observed: ${v.observedSha256}",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        if (v.sizeDeltaBytes != null && v.outcome == WatchlistOutcome.CHANGED) {
                            Text(
                                text = WatchlistComparator.formatSizeDelta(v.sizeDeltaBytes),
                                style = MaterialTheme.typography.labelSmall,
                                color = semanticColors.warningFg
                            )
                        }
                        if (!v.failureReason.isNullOrBlank()) {
                            Text(
                                text = v.failureReason,
                                style = MaterialTheme.typography.labelSmall,
                                color = semanticColors.criticalFg
                            )
                        }
                    }
                }
            }
        }
    }
}
