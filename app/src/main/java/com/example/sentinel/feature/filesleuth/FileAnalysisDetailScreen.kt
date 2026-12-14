package com.example.sentinel.feature.filesleuth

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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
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
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.ChartSegment
import com.example.sentinel.core.designsystem.CheckCoverageRow
import com.example.sentinel.core.designsystem.CompactMetricGrid
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.FriendlyVerdictPill
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.MonospaceHashWell
import com.example.sentinel.core.designsystem.OverviewMetricTileData
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SegmentedDistributionBar
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileDeletionScope
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FileAnalysisDetailScreen(
    analysisId: String,
    viewModel: FileSleuthViewModel,
    onNavigateBack: () -> Unit,
    onInspectLink: ((String) -> Unit)? = null,
    onOpenAllStrings: (() -> Unit)? = null,
    onAddToCase: ((FileAnalysisRecord) -> Unit)? = null,
    onAddToWatchlist: ((FileAnalysisRecord) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val recordFlow = remember(analysisId) { viewModel.observeAnalysisById(analysisId) }
    val record by recordFlow.collectAsStateWithLifecycle()
    val workbenchStates by viewModel.workbenchStates.collectAsStateWithLifecycle()
    val workbenchState = workbenchStates[analysisId] ?: FileWorkbenchUiState()
    val deepApkRunningIds by viewModel.deepApkRunningIds.collectAsStateWithLifecycle()
    val deepApkErrorById by viewModel.deepApkErrorById.collectAsStateWithLifecycle()
    val isDeepApkRunning = analysisId in deepApkRunningIds
    val deepApkError = deepApkErrorById[analysisId]
    val context = LocalContext.current
    val layout = LocalSentinelLayout.current
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var showDeleteDialog by remember { mutableStateOf(false) }
    var technicalDetailsExpanded by remember { mutableStateOf(false) }

    fun copyDigest(label: String, value: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboard?.setPrimaryClip(ClipData.newPlainText(label, value))
        scope.launch {
            snackbarHostState.showSnackbar("Copied $label")
        }
    }

    if (showDeleteDialog && record != null) {
        val target = record!!
        val hasTempFile = !target.sample.storedPath.isNullOrBlank()
        FileDeletionDialog(
            fileName = target.sample.firstOriginalName ?: "Unnamed file",
            hasTemporaryFile = hasTempFile,
            onDismiss = { showDeleteDialog = false },
            onDeleteTemporaryOnly = {
                showDeleteDialog = false
                viewModel.deleteSampleWithScope(
                    sampleId = target.sample.id,
                    scope = FileDeletionScope.TEMPORARY_FILE_ONLY
                ) {
                    scope.launch {
                        snackbarHostState.showSnackbar("Temporary file deleted. Analysis history retained.")
                    }
                }
            },
            onDeleteBothOrHistoryOnly = {
                showDeleteDialog = false
                val deletionScope = if (hasTempFile) {
                    FileDeletionScope.FILE_AND_HISTORY
                } else {
                    FileDeletionScope.ANALYSIS_HISTORY_ONLY
                }
                viewModel.deleteSampleWithScope(
                    sampleId = target.sample.id,
                    scope = deletionScope
                ) {
                    onNavigateBack()
                }
            },
            confirmAllTag = "detail_confirm_delete_button",
            confirmTempOnlyTag = "detail_confirm_delete_temp_only_button"
        )
    }

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("file_detail_screen"),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            SentinelSubScreenTopBar(
                title = record?.sample?.firstOriginalName ?: "File check result",
                subtitle = record?.let { SentinelCopy.layeredFileTypeTitle(it.effectiveLayeredClassification()) },
                onNavigateBack = onNavigateBack,
                backTestTag = "detail_back_button",
                actions = {
                    val currentRecord = record
                    if (currentRecord != null) {
                        if (onAddToWatchlist != null) {
                            IconButton(
                                onClick = { onAddToWatchlist(currentRecord) },
                                modifier = Modifier.testTag("add_to_watchlist_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.VerifiedUser,
                                    contentDescription = "Add to integrity watchlist",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        if (onAddToCase != null) {
                            IconButton(
                                onClick = { onAddToCase(currentRecord) },
                                modifier = Modifier.testTag("file_add_to_case_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.CreateNewFolder,
                                    contentDescription = "Add to case",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                        IconButton(
                            onClick = { showDeleteDialog = true },
                            modifier = Modifier.testTag("detail_delete_button")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.DeleteOutline,
                                contentDescription = stringResource(R.string.result_delete_button),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            )
        }
    ) { innerPadding ->
        val current = record
        if (current == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
                    .padding(layout.horizontalPadding)
            ) {
                FriendlyEmptyState(
                    icon = Icons.Filled.Info,
                    title = "Result unavailable",
                    body = "This file check may have been removed.",
                    actionLabel = stringResource(R.string.result_back),
                    onAction = onNavigateBack
                )
            }
            return@Scaffold
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .testTag("file_detail_list"),
            contentPadding = PaddingValues(
                start = layout.horizontalPadding,
                end = layout.horizontalPadding,
                top = 8.dp,
                bottom = layout.verticalPadding
            ),
            verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
        ) {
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
                            ResultSummaryBanner(current = current)
                            FileMetadataOverviewCard(current = current)
                            WhatWeCheckedSection(current = current)
                            SectionHeading(title = stringResource(R.string.result_section_what_we_found))
                            if (current.findings.isEmpty()) {
                                NoFindingsCard()
                            } else {
                                FileFindingsSeverityCard(findings = current.findings)
                                current.findings.forEach { finding ->
                                    FriendlyFindingCard(finding = finding)
                                }
                            }
                            NextStepsSection(
                                current = current,
                                onRequestDelete = { showDeleteDialog = true }
                            )
                        }

                        Column(
                            modifier = Modifier.weight(0.95f),
                            verticalArrangement = Arrangement.spacedBy(16.dp)
                        ) {
                            FileInfoSection(current = current)
                            ApkDeepInspectionSection(
                                record = current,
                                isRunning = isDeepApkRunning,
                                errorMessage = deepApkError,
                                onRunDeepInspection = { viewModel.runDeepApkInspection(current) },
                                onCopy = { label, value -> copyDigest(label, value) }
                            )
                            TechnicalDetailsSection(
                                current = current,
                                expanded = technicalDetailsExpanded,
                                onToggle = { technicalDetailsExpanded = !technicalDetailsExpanded },
                                onCopy = { label, value -> copyDigest(label, value) }
                            )
                            FileWorkbenchSection(
                                hasQuarantineFile = !current.sample.storedPath.isNullOrBlank(),
                                workbenchState = workbenchState,
                                onLoadWorkbench = { minLen -> viewModel.loadWorkbench(current, minLen) },
                                onChangeHexOffset = { offset ->
                                    current.sample.storedPath?.let { path ->
                                        viewModel.loadHexPage(current.id, path, offset)
                                    }
                                },
                                onCopyText = { label, value -> copyDigest(label, value) },
                                onInspectLink = onInspectLink,
                                onOpenAllStrings = onOpenAllStrings
                            )
                        }
                    }
                }
            } else {
                // Compact & Medium single-column responsive layout
                item { ResultSummaryBanner(current = current) }
                item { FileMetadataOverviewCard(current = current) }
                item { WhatWeCheckedSection(current = current) }
                item { SectionHeading(title = stringResource(R.string.result_section_what_we_found)) }

                if (current.findings.isEmpty()) {
                    item { NoFindingsCard() }
                } else {
                    item { FileFindingsSeverityCard(findings = current.findings) }
                    items(current.findings, key = { it.id }) { finding ->
                        FriendlyFindingCard(finding = finding)
                    }
                }

                item { FileInfoSection(current = current) }
                item {
                    ApkDeepInspectionSection(
                        record = current,
                        isRunning = isDeepApkRunning,
                        errorMessage = deepApkError,
                        onRunDeepInspection = { viewModel.runDeepApkInspection(current) },
                        onCopy = { label, value -> copyDigest(label, value) }
                    )
                }
                item {
                    NextStepsSection(
                        current = current,
                        onRequestDelete = { showDeleteDialog = true }
                    )
                }
                item {
                    TechnicalDetailsSection(
                        current = current,
                        expanded = technicalDetailsExpanded,
                        onToggle = { technicalDetailsExpanded = !technicalDetailsExpanded },
                        onCopy = { label, value -> copyDigest(label, value) }
                    )
                }
                item {
                    FileWorkbenchSection(
                        hasQuarantineFile = !current.sample.storedPath.isNullOrBlank(),
                        workbenchState = workbenchState,
                        onLoadWorkbench = { minLen -> viewModel.loadWorkbench(current, minLen) },
                        onChangeHexOffset = { offset ->
                            current.sample.storedPath?.let { path ->
                                viewModel.loadHexPage(current.id, path, offset)
                            }
                        },
                        onCopyText = { label, value -> copyDigest(label, value) },
                        onInspectLink = onInspectLink,
                        onOpenAllStrings = onOpenAllStrings
                    )
                }
            }
        }
    }
}

@Composable
private fun ResultSummaryBanner(current: FileAnalysisRecord) {
    val colors = LocalSentinelColors.current
    val classification = current.effectiveLayeredClassification()
    val isLimitedBasicCheck = current.isolationMode == IsolationMode.RESTRICTED_GENERIC || current.checksNotRun.isNotEmpty()
    // Never present a bright green "safe" banner when only basic checks ran.
    val (bannerBg, bannerBorder) = when (current.verdict) {
        Verdict.NOT_FLAGGED -> if (isLimitedBasicCheck) {
            colors.infoBg.copy(alpha = 0.72f) to colors.infoFg.copy(alpha = 0.25f)
        } else {
            colors.positiveBg to colors.positiveFg.copy(alpha = 0.22f)
        }
        Verdict.SUSPICIOUS -> colors.warningBg to colors.warningFg.copy(alpha = 0.25f)
        Verdict.LIKELY_MALICIOUS, Verdict.KNOWN_MALICIOUS ->
            colors.criticalBg to colors.criticalFg.copy(alpha = 0.25f)
        Verdict.UNDETERMINED -> colors.mutedBg to MaterialTheme.colorScheme.outlineVariant
    }

    SentinelCard(
        containerColor = bannerBg,
        borderColor = bannerBorder,
        modifier = Modifier.testTag("file_result_summary_banner")
    ) {
        FriendlyVerdictPill(verdict = current.verdict)
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = SentinelCopy.verdictHeadline(current.verdict),
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = SentinelCopy.verdictSummary(current.verdict),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        SentinelCopy.layeredFileTypeSubtitle(classification)?.let { note ->
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = note,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (current.status == AnalysisStatus.PARTIAL_LIMIT_HIT || current.limitsHit.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Note: Some checks stopped early due to safety size or time limits.",
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
                color = colors.warningFg
            )
        }
    }
}

@Composable
private fun WhatWeCheckedSection(current: FileAnalysisRecord) {
    var detailsExpanded by remember { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = "Coverage")
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard(modifier = Modifier.testTag("file_coverage_panel")) {
            KeyValueLine(
                label = "Checks completed",
                value = "${current.checksRun.size}"
            )
            KeyValueLine(
                label = "Not checked",
                value = "${current.checksNotRun.size}"
            )
            Spacer(modifier = Modifier.height(8.dp))
            InformationalNotice(
                text = "A skipped check is not a passed check. These results do not prove the file is safe."
            )
            Spacer(modifier = Modifier.height(10.dp))
            ExpandableDetailsSection(
                title = "View full check coverage",
                subtitle = "See every completed and skipped check",
                expanded = detailsExpanded,
                onToggle = { detailsExpanded = !detailsExpanded },
                toggleTestTag = "file_coverage_details_toggle"
            ) {
                Text(
                    text = "Checks completed (${current.checksRun.size})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                current.checksRun.forEach { check ->
                    CheckCoverageRow(
                        text = SentinelCopy.friendlyCheckName(check),
                        executed = true
                    )
                }
                if (current.checksNotRun.isNotEmpty()) {
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 10.dp),
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                    Text(
                        text = "Not checked (${current.checksNotRun.size})",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    current.checksNotRun.forEach { skipped ->
                        CheckCoverageRow(
                            text = skipped,
                            executed = false
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun NoFindingsCard() {
    SentinelCard {
        Text(
            text = "No warning signs found in basic checks",
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = stringResource(R.string.result_no_findings_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun FileInfoSection(current: FileAnalysisRecord) {
    val classification = current.effectiveLayeredClassification()
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.result_section_file_info))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard(modifier = Modifier.testTag("file_info_card")) {
            KeyValueLine(
                label = "File name",
                value = current.sample.firstOriginalName ?: "Unnamed file"
            )
            KeyValueLine(
                label = "Container format",
                value = SentinelCopy.friendlyFileType(classification.containerFormat)
            )
            KeyValueLine(
                label = "File extension",
                value = classification.declaredExtension?.let { ".$it" } ?: "None"
            )
            if (classification.packageFormat == PackageFormat.APK_CANDIDATE ||
                classification.packageFormat == PackageFormat.APK_STRUCTURE_VERIFIED ||
                classification.declaredExtension in setOf("apk", "xapk", "apks", "apkm")
            ) {
                KeyValueLine(
                    label = "APK structure",
                    value = SentinelCopy.structureValidationLabel(classification.structureValidation)
                )
                KeyValueLine(
                    label = "Signature",
                    value = SentinelCopy.signatureStatusLabel(classification.signatureStatus)
                )
            }
            KeyValueLine(
                label = "File size",
                value = SentinelFormatters.formatBytes(current.sample.sizeBytes)
            )
            KeyValueLine(
                label = "Checked",
                value = SentinelCopy.friendlyDate(current.completedAtUtcMs ?: current.startedAtUtcMs)
            )
        }
    }
}

@Composable
private fun FileMetadataOverviewCard(current: FileAnalysisRecord) {
    val colors = LocalSentinelColors.current
    val classification = current.effectiveLayeredClassification()
    val hasTempCopy = !current.sample.storedPath.isNullOrBlank()
    val tiles = listOf(
        OverviewMetricTileData(
            label = "File size",
            value = SentinelFormatters.formatBytes(current.sample.sizeBytes),
            supportingText = "${current.sample.sizeBytes} bytes",
            accentColor = MaterialTheme.colorScheme.primary,
            containerColor = colors.subtleSurface,
            testTag = "file_meta_size"
        ),
        OverviewMetricTileData(
            label = "Container & format",
            value = SentinelCopy.layeredFileTypeTitle(classification),
            supportingText = SentinelCopy.layeredFileTypeSubtitle(classification)
                ?: (current.sample.detectionConfidence.name.lowercase()
                    .replaceFirstChar { it.uppercase() } + " confidence"),
            accentColor = colors.infoFg,
            containerColor = colors.infoBg.copy(alpha = 0.55f),
            testTag = "file_meta_type"
        ),
        OverviewMetricTileData(
            label = "Hashes",
            value = "3 computed",
            supportingText = "SHA-256 · SHA-1 · MD5",
            accentColor = colors.infoFg,
            containerColor = colors.subtleSurface,
            testTag = "file_meta_hashes"
        ),
        OverviewMetricTileData(
            label = "Temporary copy",
            value = if (hasTempCopy) "Stored" else "Deleted",
            supportingText = if (hasTempCopy) "In app quarantine" else "History retained",
            accentColor = if (hasTempCopy) MaterialTheme.colorScheme.onSurface else colors.mutedFg,
            containerColor = colors.subtleSurface,
            testTag = "file_meta_temp_copy"
        )
    )

    SentinelCard(modifier = Modifier.testTag("file_metadata_overview_card")) {
        CompactMetricGrid(tiles = tiles)
    }
}

@Composable
private fun FileFindingsSeverityCard(findings: List<Finding>) {
    val colors = LocalSentinelColors.current
    val criticalHigh = findings.count { it.severity == Severity.CRITICAL || it.severity == Severity.HIGH }
    val medium = findings.count { it.severity == Severity.MEDIUM }
    val lowInfo = findings.count { it.severity == Severity.LOW || it.severity == Severity.INFO }

    SentinelCard {
        SegmentedDistributionBar(
            title = "Findings breakdown",
            subtitle = "Recorded from offline file signature, structure, and archive checks.",
            segments = listOf(
                ChartSegment("High / Critical", criticalHigh, colors.criticalFg),
                ChartSegment("Review", medium, colors.warningFg),
                ChartSegment("Low / Info", lowInfo, colors.infoFg)
            ),
            emptyMessage = "No warning signs recorded.",
            barTestTag = "file_findings_severity_chart"
        )
    }
}

@Composable
private fun NextStepsSection(
    current: FileAnalysisRecord,
    onRequestDelete: () -> Unit
) {
    val hasTempCopy = !current.sample.storedPath.isNullOrBlank()
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.result_section_next_steps))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            Text(
                text = if (current.verdict == Verdict.NOT_FLAGGED) {
                    stringResource(R.string.result_next_steps_not_flagged)
                } else {
                    stringResource(R.string.result_next_steps_flagged)
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(14.dp))
            OutlinedButton(
                onClick = onRequestDelete,
                colors = ButtonDefaults.outlinedButtonColors(
                    contentColor = MaterialTheme.colorScheme.error
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("detail_remove_file_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.DeleteOutline,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    if (hasTempCopy) {
                        stringResource(R.string.result_delete_button)
                    } else {
                        "Delete analysis history"
                    }
                )
            }
        }
    }
}

@Composable
private fun TechnicalDetailsSection(
    current: FileAnalysisRecord,
    expanded: Boolean,
    onToggle: () -> Unit,
    onCopy: (String, String) -> Unit
) {
    ExpandableDetailsSection(
        title = stringResource(R.string.result_section_technical_details),
        subtitle = stringResource(R.string.result_technical_details_hint),
        expanded = expanded,
        onToggle = onToggle,
        toggleTestTag = "technical_details_toggle"
    ) {
        Text(
            text = "Cryptographic hashes",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(8.dp))
        MonospaceHashWell(
            label = "SHA-256",
            value = current.sample.sha256,
            onCopy = { onCopy("SHA-256", current.sample.sha256) },
            copyTag = "copy_sha256_button"
        )
        Spacer(modifier = Modifier.height(8.dp))
        MonospaceHashWell(
            label = "SHA-1",
            value = current.sample.sha1,
            onCopy = { onCopy("SHA-1", current.sample.sha1) },
            copyTag = "copy_sha1_button"
        )
        Spacer(modifier = Modifier.height(8.dp))
        MonospaceHashWell(
            label = "MD5",
            value = current.sample.md5,
            onCopy = { onCopy("MD5", current.sample.md5) },
            copyTag = "copy_md5_button"
        )

        HorizontalDivider(
            modifier = Modifier.padding(vertical = 14.dp),
            color = MaterialTheme.colorScheme.outlineVariant
        )

        Text(
            text = "Signature & parser metadata",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(6.dp))
        KeyValueLine("Detected format", current.sample.detectedType.displayName)
        KeyValueLine("Signature basis", current.sample.signatureLabel)
        KeyValueLine(
            "Detection confidence",
            current.sample.detectionConfidence.name,
            monospaceValue = true
        )
        if (current.sample.magicHexPreview.isNotBlank()) {
            KeyValueLine(
                "Header bytes",
                current.sample.magicHexPreview,
                monospaceValue = true
            )
        }
        KeyValueLine(
            "Declared MIME",
            current.sample.declaredMime ?: "Unreported",
            monospaceValue = true
        )
        KeyValueLine(
            "Exact byte size",
            "${current.sample.sizeBytes} bytes",
            monospaceValue = true
        )
        KeyValueLine(
            "Analysis mode",
            SentinelCopy.isolationLabel(current.isolationMode)
        )
        KeyValueLine("Engine version", current.engineVersion, monospaceValue = true)
        KeyValueLine(
            "Quarantine copy ID",
            current.sample.storedPath ?: "Removed",
            monospaceValue = true
        )
        KeyValueLine(
            "Imported (UTC)",
            SentinelFormatters.formatUtcTimestamp(current.sample.importedAtUtcMs),
            monospaceValue = true
        )

        if (current.stageTimingsMs.isNotEmpty()) {
            HorizontalDivider(
                modifier = Modifier.padding(vertical = 14.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )
            Text(
                text = "Recorded stage timings",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            current.stageTimingsMs.forEach { (stage, durationMs) ->
                KeyValueLine(
                    label = stage,
                    value = "$durationMs ms",
                    monospaceValue = true
                )
            }
        }

        if (current.findings.isNotEmpty()) {
            HorizontalDivider(
                modifier = Modifier.padding(vertical = 14.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )
            Text(
                text = "Finding evidence codes",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            current.findings.forEach { finding ->
                Column(modifier = Modifier.padding(vertical = 4.dp)) {
                    Text(
                        text = "${finding.code} · ${finding.severity.name} · ${finding.confidence.name} · ${finding.evidenceClass.name}",
                        style = MaterialTheme.typography.labelSmall.copy(
                            fontFamily = JetBrainsMonoFontFamily
                        ),
                        color = MaterialTheme.colorScheme.primary
                    )
                    Text(
                        text = "Rule: ${finding.ruleId} · ${finding.title}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }

        if (current.checksNotRun.isNotEmpty()) {
            HorizontalDivider(
                modifier = Modifier.padding(vertical = 14.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )
            Text(
                text = "Not included in this check",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(6.dp))
            current.checksNotRun.forEach { skipped ->
                CheckCoverageRow(text = skipped, executed = false)
            }
        }
    }
}

@Composable
private fun FriendlyFindingCard(finding: Finding) {
    val colors = LocalSentinelColors.current
    SentinelCard(
        containerColor = colors.warningBg.copy(alpha = 0.55f),
        borderColor = colors.warningFg.copy(alpha = 0.25f)
    ) {
        Row(
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = Icons.Filled.Warning,
                contentDescription = null,
                tint = colors.warningFg,
                modifier = Modifier
                    .padding(top = 2.dp)
                    .size(20.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = finding.title,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = finding.explanation,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
