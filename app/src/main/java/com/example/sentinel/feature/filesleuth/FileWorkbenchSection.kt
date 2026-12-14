package com.example.sentinel.feature.filesleuth

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Search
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
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.ChartSegment
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.SegmentedDistributionBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.core.designsystem.StringDensityStripChart
import com.example.sentinel.domain.usecase.FileWorkbenchSnapshot
import com.example.sentinel.engine.file.EntropyAnalysisResult
import com.example.sentinel.engine.file.ExtractedIocType
import com.example.sentinel.engine.file.HexPage
import com.example.sentinel.engine.file.IocExtractionResult
import com.example.sentinel.engine.file.StringDensityCalculator
import com.example.sentinel.engine.file.StringEncoding
import com.example.sentinel.engine.file.StringQuality
import com.example.sentinel.engine.file.StringsExtractionResult

enum class WorkbenchTab(val label: String, val testTag: String) {
    STRINGS("Strings", "workbench_tab_strings"),
    ENTROPY("Entropy", "workbench_tab_entropy"),
    HEX("Hex", "workbench_tab_hex"),
    IOCS("Indicators", "workbench_tab_iocs")
}

data class FileWorkbenchUiState(
    val isLoading: Boolean = false,
    val errorMessage: String? = null,
    val snapshot: FileWorkbenchSnapshot? = null,
    val isLoadingHexPage: Boolean = false
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FileWorkbenchSection(
    hasQuarantineFile: Boolean,
    workbenchState: FileWorkbenchUiState,
    onLoadWorkbench: (minStringLength: Int) -> Unit,
    onChangeHexOffset: (Long) -> Unit,
    onCopyText: (label: String, value: String) -> Unit,
    onInspectLink: ((String) -> Unit)? = null,
    onOpenAllStrings: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    var expanded by rememberSaveable { mutableStateOf(false) }
    var selectedTab by rememberSaveable { mutableStateOf(WorkbenchTab.STRINGS) }
    var minStringLength by rememberSaveable { mutableIntStateOf(4) }
    var stringQuery by rememberSaveable { mutableStateOf("") }
    var selectedEncodingName by rememberSaveable { mutableStateOf<String?>(null) }
    var showRawLowConfidence by rememberSaveable { mutableStateOf(false) }

    val selectedEncoding = remember(selectedEncodingName) {
        selectedEncodingName?.let { name -> StringEncoding.entries.firstOrNull { it.name == name } }
    }

    ExpandableDetailsSection(
        title = "Advanced file inspection",
        subtitle = "Strings, entropy profile, paginated hex view, and extracted indicators",
        expanded = expanded,
        onToggle = {
            val next = !expanded
            expanded = next
            if (next && workbenchState.snapshot == null && !workbenchState.isLoading && hasQuarantineFile) {
                onLoadWorkbench(minStringLength)
            }
        },
        toggleTestTag = "file_workbench_toggle",
        modifier = modifier
    ) {
        if (!hasQuarantineFile) {
            InformationalNotice(
                text = "The quarantined file copy has already been removed. Re-import the file to run strings, entropy, or hex inspection."
            )
            return@ExpandableDetailsSection
        }

        if (workbenchState.isLoading) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                Text(
                    text = "Inspecting quarantined file safely…",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            return@ExpandableDetailsSection
        }

        workbenchState.errorMessage?.let { err ->
            Text(
                text = err,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error
            )
            Spacer(modifier = Modifier.height(8.dp))
            Button(
                onClick = { onLoadWorkbench(minStringLength) },
                modifier = Modifier.testTag("workbench_retry_button")
            ) {
                Text("Try again")
            }
            return@ExpandableDetailsSection
        }

        val snapshot = workbenchState.snapshot
        if (snapshot == null) {
            Button(
                onClick = { onLoadWorkbench(minStringLength) },
                modifier = Modifier.testTag("workbench_load_button")
            ) {
                Text("Run deep inspection")
            }
            return@ExpandableDetailsSection
        }

        // Material 3 PrimaryTabRow replacing cluttered chip rows
        PrimaryTabRow(
            selectedTabIndex = selectedTab.ordinal,
            containerColor = MaterialTheme.colorScheme.surfaceContainerLowest,
            modifier = Modifier
                .fillMaxWidth()
                .clip(MaterialTheme.shapes.medium)
        ) {
            WorkbenchTab.entries.forEach { tab ->
                Tab(
                    selected = selectedTab == tab,
                    onClick = { selectedTab = tab },
                    text = {
                        Text(
                            text = tab.label,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    },
                    modifier = Modifier.testTag(tab.testTag)
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        when (selectedTab) {
            WorkbenchTab.STRINGS -> StringsTabContent(
                result = snapshot.stringsResult,
                minLength = minStringLength,
                searchQuery = stringQuery,
                selectedEncoding = selectedEncoding,
                showRawLowConfidence = showRawLowConfidence,
                onSearchChange = { stringQuery = it },
                onMinLengthChange = { nextLen ->
                    minStringLength = nextLen
                    onLoadWorkbench(nextLen)
                },
                onEncodingChange = { selectedEncodingName = it?.name },
                onToggleRawLowConfidence = { showRawLowConfidence = it },
                onCopy = onCopyText,
                onJumpToHexOffset = { byteOffset ->
                    // Align offset to 16-byte hex row boundary and switch directly to Hex tab
                    val aligned = (byteOffset / 16L) * 16L
                    selectedTab = WorkbenchTab.HEX
                    onChangeHexOffset(aligned)
                },
                onOpenAllStrings = onOpenAllStrings
            )

            WorkbenchTab.ENTROPY -> EntropyTabContent(result = snapshot.entropyResult)

            WorkbenchTab.HEX -> HexTabContent(
                page = snapshot.hexPage,
                isLoadingPage = workbenchState.isLoadingHexPage,
                onChangeOffset = onChangeHexOffset
            )

            WorkbenchTab.IOCS -> IndicatorsTabContent(
                result = snapshot.iocResult,
                onCopy = onCopyText,
                onInspectLink = onInspectLink
            )
        }
    }
}

@Composable
private fun StringsTabContent(
    result: StringsExtractionResult,
    minLength: Int,
    searchQuery: String,
    selectedEncoding: StringEncoding?,
    showRawLowConfidence: Boolean,
    onSearchChange: (String) -> Unit,
    onMinLengthChange: (Int) -> Unit,
    onEncodingChange: (StringEncoding?) -> Unit,
    onToggleRawLowConfidence: (Boolean) -> Unit,
    onCopy: (String, String) -> Unit,
    onJumpToHexOffset: (Long) -> Unit,
    onOpenAllStrings: (() -> Unit)? = null
) {
    val colors = LocalSentinelColors.current
    var showInlineFullList by rememberSaveable { mutableStateOf(false) }
    var selectedBucketIndex by rememberSaveable { mutableStateOf<Int?>(null) }

    val densityProfile = remember(result, showRawLowConfidence) {
        StringDensityCalculator.calculate(
            result = result,
            includeLowConfidence = showRawLowConfidence
        )
    }
    val selectedBucket = selectedBucketIndex?.let { idx -> densityProfile.buckets.getOrNull(idx) }

    val filtered = remember(result.strings, searchQuery, selectedEncoding, showRawLowConfidence, selectedBucket) {
        val q = searchQuery.trim()
        result.strings.filter { item ->
            val qualityOk = showRawLowConfidence || item.quality == StringQuality.HIGH_CONFIDENCE
            val encodingOk = selectedEncoding == null || item.encoding == selectedEncoding
            val queryOk = q.isEmpty() || item.value.contains(q, ignoreCase = true)
            val rangeOk = selectedBucket == null || selectedBucket.containsOffset(item.offset)
            qualityOk && encodingOk && queryOk && rangeOk
        }
    }

    // Explicit limit notice when extraction cap is reached
    if (result.truncatedByStringCap) {
        InformationalNotice(
            text = "Showing the first ${result.maxStringsLimit} matching strings. The extraction limit was reached.",
            modifier = Modifier.testTag("strings_limit_notice")
        )
        Spacer(modifier = Modifier.height(10.dp))
    } else if (result.truncatedByByteCap) {
        InformationalNotice(
            text = "Scanned the first ${SentinelFormatters.formatBytes(result.bytesScanned)} of ${SentinelFormatters.formatBytes(result.totalFileBytes)}. The byte scan limit was reached.",
            modifier = Modifier.testTag("strings_limit_notice")
        )
        Spacer(modifier = Modifier.height(10.dp))
    }

    // Search field with clear action
    OutlinedTextField(
        value = searchQuery,
        onValueChange = onSearchChange,
        placeholder = { Text("Search extracted strings") },
        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
        trailingIcon = {
            if (searchQuery.isNotEmpty()) {
                IconButton(
                    onClick = { onSearchChange("") },
                    modifier = Modifier.testTag("workbench_strings_search_clear")
                ) {
                    Icon(Icons.Filled.Close, contentDescription = "Clear search")
                }
            }
        },
        singleLine = true,
        modifier = Modifier
            .fillMaxWidth()
            .testTag("workbench_strings_search")
    )

    Spacer(modifier = Modifier.height(8.dp))

    // Single horizontally scrollable filter strip (Min length + Encoding)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        listOf(4, 8, 12).forEach { len ->
            FilterChip(
                selected = minLength == len,
                onClick = { onMinLengthChange(len) },
                label = { Text("Min $len") },
                modifier = Modifier.testTag("strings_minlen_$len")
            )
        }
        FilterChip(
            selected = selectedEncoding == null,
            onClick = { onEncodingChange(null) },
            label = { Text("All") },
            modifier = Modifier.testTag("strings_encoding_all")
        )
        StringEncoding.entries.forEach { enc ->
            FilterChip(
                selected = selectedEncoding == enc,
                onClick = { onEncodingChange(if (selectedEncoding == enc) null else enc) },
                label = { Text(enc.label) },
                modifier = Modifier.testTag("strings_encoding_${enc.name.lowercase()}")
            )
        }
    }

    Spacer(modifier = Modifier.height(6.dp))

    // Explicit opt-in toggle for raw/low-confidence binary runs (never silently discarded)
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                text = "Show raw/low-confidence strings",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
            Text(
                text = if (!showRawLowConfidence && result.lowConfidenceCount > 0) {
                    "${result.lowConfidenceCount} noisy binary run(s) hidden by default"
                } else {
                    "${result.highConfidenceCount} readable · ${result.lowConfidenceCount} raw/noisy"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Switch(
            checked = showRawLowConfidence,
            onCheckedChange = onToggleRawLowConfidence,
            modifier = Modifier.testTag("strings_show_raw_toggle")
        )
    }

    Spacer(modifier = Modifier.height(8.dp))

    StringDensityStripChart(
        profile = densityProfile,
        selectedBucketIndex = selectedBucketIndex,
        onSelectBucket = { selectedBucketIndex = it },
        onJumpToHexOffset = onJumpToHexOffset
    )

    Spacer(modifier = Modifier.height(10.dp))

    Text(
        text = "${filtered.size} matching · Scanned ${SentinelFormatters.formatBytes(result.bytesScanned)} (${result.ruleVersion})",
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )

    Spacer(modifier = Modifier.height(8.dp))

    val previewItems = remember(filtered, showInlineFullList, searchQuery, selectedEncoding, showRawLowConfidence, selectedBucket) {
        val isFiltered = searchQuery.isNotBlank() || selectedEncoding != null || showRawLowConfidence || selectedBucket != null
        if (showInlineFullList || isFiltered) filtered else filtered.take(5)
    }

    if (filtered.isEmpty()) {
        Text(
            text = if (!showRawLowConfidence && result.lowConfidenceCount > 0) {
                "No readable strings matched this filter. Enable \"Show raw/low-confidence strings\" to inspect ${result.lowConfidenceCount} raw run(s)."
            } else {
                "No extracted strings matched your current filter."
            },
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.testTag("strings_empty_state")
        )
    } else {
        val showingPreviewOnly = previewItems.size < filtered.size
        if (showingPreviewOnly) {
            Text(
                text = "Previewing ${previewItems.size} of ${filtered.size} readable strings",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("strings_preview_caption")
            )
            Spacer(modifier = Modifier.height(6.dp))
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(MaterialTheme.shapes.medium)
                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                .padding(horizontal = 10.dp, vertical = 4.dp)
                .testTag("strings_results_list"),
            verticalArrangement = Arrangement.spacedBy(2.dp)
        ) {
            previewItems.forEachIndexed { idx, item ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 8.dp)
                ) {
                    Text(
                        text = item.value,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 3,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            StatusPill(
                                text = item.encoding.label,
                                backgroundColor = colors.mutedBg,
                                contentColor = colors.mutedFg
                            )
                            Text(
                                text = "0x%06X · %d B".format(item.offset, item.byteLength) +
                                    if (item.occurrenceCount > 1) " · ×${item.occurrenceCount}" else "",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (item.quality == StringQuality.LOW_CONFIDENCE) {
                                StatusPill(
                                    text = "Raw",
                                    backgroundColor = colors.warningBg,
                                    contentColor = colors.warningFg
                                )
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            TextButton(
                                onClick = { onJumpToHexOffset(item.offset) },
                                modifier = Modifier.testTag("string_jump_hex_$idx")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.Code,
                                    contentDescription = "Inspect offset in Hex viewer",
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("Hex")
                            }
                            IconButton(
                                onClick = { onCopy("Extracted string", item.value) },
                                modifier = Modifier
                                    .size(48.dp)
                                    .testTag("string_copy_$idx")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.ContentCopy,
                                    contentDescription = "Copy string",
                                    modifier = Modifier.size(18.dp),
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }
                }
                if (idx < previewItems.lastIndex) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                }
            }
        }

        if (filtered.size > 5 || onOpenAllStrings != null) {
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedButton(
                onClick = {
                    if (onOpenAllStrings != null) {
                        onOpenAllStrings()
                    } else {
                        showInlineFullList = !showInlineFullList
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("workbench_view_all_strings_button")
            ) {
                Text(
                    if (onOpenAllStrings != null) {
                        "View all strings (${result.strings.size})"
                    } else if (showInlineFullList) {
                        "Show concise preview (top 5)"
                    } else {
                        "View all strings (${filtered.size})"
                    }
                )
            }
        }
    }
}

@Composable
private fun EntropyTabContent(result: EntropyAnalysisResult) {
    val colors = LocalSentinelColors.current
    val primaryColor = MaterialTheme.colorScheme.primary
    val highColor = colors.warningFg
    val trackColor = MaterialTheme.colorScheme.surfaceContainerLow

    Text(
        text = result.summaryLabel,
        style = MaterialTheme.typography.titleSmall,
        fontWeight = FontWeight.SemiBold,
        color = MaterialTheme.colorScheme.onSurface
    )
    Spacer(modifier = Modifier.height(4.dp))
    Text(
        text = result.plainExplanation,
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(10.dp))

    if (result.truncated) {
        InformationalNotice(
            text = "Sampled the first ${SentinelFormatters.formatBytes(result.bytesScanned)} of ${SentinelFormatters.formatBytes(result.totalFileBytes)} across ${result.blocks.size} windows (memory-bounded scan)."
        )
        Spacer(modifier = Modifier.height(10.dp))
    }

    if (result.blocks.isNotEmpty()) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Block entropy (${result.blocks.size} windows · 0.0–8.0 bits/byte)",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(1f)
            )
            if (!result.isCompressedFormatExempt) {
                Text(
                    text = "Amber ≥ 7.2",
                    style = MaterialTheme.typography.labelSmall,
                    color = highColor
                )
            }
        }
        Spacer(modifier = Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(
                modifier = Modifier
                    .height(92.dp)
                    .padding(end = 6.dp),
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "8.0",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "4.0",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "0.0",
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(92.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(trackColor)
                    .padding(8.dp)
                    .testTag("workbench_entropy_chart")
            ) {
                Canvas(modifier = Modifier.fillMaxWidth().height(76.dp)) {
                    val count = result.blocks.size
                    if (count == 0) return@Canvas
                    val gap = 2.dp.toPx()
                    val totalGap = gap * (count - 1).coerceAtLeast(0)
                    val barWidth = ((size.width - totalGap) / count).coerceAtLeast(2f)
                    val thresholdY = size.height * (1f - (7.2f / 8.0f))
                    drawLine(
                        color = highColor.copy(alpha = 0.35f),
                        start = Offset(0f, thresholdY),
                        end = Offset(size.width, thresholdY),
                        strokeWidth = 1.dp.toPx()
                    )
                    result.blocks.forEachIndexed { idx, block ->
                        val ratio = (block.entropyBits / 8.0).toFloat().coerceIn(0.03f, 1f)
                        val barHeight = size.height * ratio
                        val x = idx * (barWidth + gap)
                        val y = size.height - barHeight
                        val barColor = if (!result.isCompressedFormatExempt && block.entropyBits >= 7.2) {
                            highColor
                        } else {
                            primaryColor
                        }
                        drawRoundRect(
                            color = barColor,
                            topLeft = Offset(x, y),
                            size = Size(barWidth, barHeight),
                            cornerRadius = CornerRadius(3f, 3f)
                        )
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(4.dp))
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 30.dp),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "0 B",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = SentinelFormatters.formatBytes(result.bytesScanned),
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        Spacer(modifier = Modifier.height(12.dp))
    } else {
        Text(
            text = "No byte blocks available to plot for an empty file.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.testTag("workbench_entropy_empty")
        )
        Spacer(modifier = Modifier.height(10.dp))
    }

    val profile = result.byteClassProfile
    SegmentedDistributionBar(
        title = "Byte structure composition",
        subtitle = if (profile.totalBytes > 0L) {
            "Distribution across ${SentinelFormatters.formatBytes(profile.totalBytes)} scanned."
        } else {
            null
        },
        segments = listOf(
            ChartSegment("Printable text", profile.printableAsciiBytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), colors.positiveFg),
            ChartSegment("Whitespace", profile.whitespaceBytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), colors.infoFg),
            ChartSegment("Null bytes", profile.nullBytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), colors.mutedFg),
            ChartSegment("Binary / non-ASCII", profile.binaryControlBytes.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), primaryColor)
        ),
        emptyMessage = "No bytes available to classify file structure.",
        barTestTag = "workbench_byte_profile_chart"
    )
    Spacer(modifier = Modifier.height(10.dp))

    KeyValueLine("Overall Shannon entropy", "%.3f / 8.000 bits/byte".format(result.overallEntropyBits), monospaceValue = true)
    KeyValueLine("Windows evaluated", "${result.blocks.size}", monospaceValue = true)
    if (result.windowSizeBytes > 0L) {
        KeyValueLine("Window size", SentinelFormatters.formatBytes(result.windowSizeBytes), monospaceValue = true)
    }
    if (result.minBlockEntropyBits != null && result.averageBlockEntropyBits != null && result.maxBlockEntropyBits != null) {
        KeyValueLine(
            "Block min / avg / max",
            "%.2f / %.2f / %.2f bits/byte".format(
                result.minBlockEntropyBits,
                result.averageBlockEntropyBits,
                result.maxBlockEntropyBits
            ),
            monospaceValue = true
        )
    }
    KeyValueLine("Bytes analyzed", "${SentinelFormatters.formatBytes(result.bytesScanned)} of ${SentinelFormatters.formatBytes(result.totalFileBytes)}")
    KeyValueLine(
        "Compressed format exemption",
        if (result.isCompressedFormatExempt) "Applied (naturally compressed type)" else "Not exempt"
    )
    Spacer(modifier = Modifier.height(6.dp))
    InformationalNotice(
        text = "Entropy is a structural characteristic, not a malware verdict. Compressed archives, media, and encrypted backups naturally have high entropy."
    )
}

@Composable
private fun HexTabContent(
    page: HexPage,
    isLoadingPage: Boolean,
    onChangeOffset: (Long) -> Unit
) {
    val rangeEnd = (page.offset + page.bytesRead).coerceAtLeast(page.offset)
    Text(
        text = "Offset 0x%06X · Bytes %d–%d of %d (paginated)".format(
            page.offset,
            page.offset,
            rangeEnd,
            page.totalFileSizeBytes
        ),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.testTag("workbench_hex_range")
    )
    Spacer(modifier = Modifier.height(8.dp))

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLow)
            .padding(10.dp)
            .testTag("workbench_hex_box")
    ) {
        if (isLoadingPage) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                Text("Loading hex page…", style = MaterialTheme.typography.bodySmall)
            }
        } else if (page.lines.isEmpty()) {
            Text(
                text = "No bytes available at this offset.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        } else {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                page.lines.forEach { line ->
                    Text(
                        text = "${line.offsetHex}  ${line.hexColumns}  ${line.asciiPreview}",
                        style = MaterialTheme.typography.bodySmall.copy(
                            fontFamily = JetBrainsMonoFontFamily,
                            fontSize = 11.sp,
                            lineHeight = 15.sp
                        ),
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }
    }

    Spacer(modifier = Modifier.height(10.dp))

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        OutlinedButton(
            onClick = { onChangeOffset(page.previousOffset) },
            enabled = page.hasPreviousPage && !isLoadingPage,
            modifier = Modifier
                .weight(1f)
                .testTag("hex_prev_button")
        ) {
            Text("Previous")
        }
        OutlinedButton(
            onClick = { onChangeOffset(page.nextOffset) },
            enabled = page.hasNextPage && !isLoadingPage,
            modifier = Modifier
                .weight(1f)
                .testTag("hex_next_button")
        ) {
            Text("Next 256 B")
        }
    }
}

@Composable
private fun IndicatorsTabContent(
    result: IocExtractionResult,
    onCopy: (String, String) -> Unit,
    onInspectLink: ((String) -> Unit)?
) {
    val colors = LocalSentinelColors.current

    if (result.iocs.isEmpty()) {
        Text(
            text = "No web links, domains, IP addresses, or embedded hashes were found in the scanned strings.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        return
    }

    val countLabel = if (result.iocs.size == 1) "1 indicator" else "${result.iocs.size} indicators"
    Text(
        text = "Extracted $countLabel from ${result.scannedStringCount} strings. Indicators are also saved locally for cross-module reference.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Spacer(modifier = Modifier.height(8.dp))

    LazyColumn(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 120.dp, max = 380.dp)
            .clip(MaterialTheme.shapes.medium)
            .background(MaterialTheme.colorScheme.surfaceContainerLow)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp)
    ) {
        itemsIndexed(
            items = result.iocs.take(100),
            key = { idx, ioc -> "${ioc.type.name}_${ioc.normalizedValue}_$idx" }
        ) { idx, ioc ->
            val inspectTarget = when (ioc.type) {
                ExtractedIocType.URL -> ioc.value
                ExtractedIocType.DOMAIN -> "https://${ioc.normalizedValue}"
                else -> null
            }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    StatusPill(
                        text = ioc.type.displayName,
                        backgroundColor = colors.infoBg,
                        contentColor = colors.infoFg
                    )
                    Spacer(modifier = Modifier.height(3.dp))
                    Text(
                        text = ioc.value,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (inspectTarget != null && onInspectLink != null) {
                        IconButton(
                            onClick = { onInspectLink(inspectTarget) },
                            modifier = Modifier
                                .size(48.dp)
                                .testTag("ioc_inspect_link_$idx")
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Link,
                                contentDescription = "Check in Link Checker",
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(18.dp)
                            )
                        }
                    }
                    IconButton(
                        onClick = { onCopy(ioc.type.displayName, ioc.value) },
                        modifier = Modifier.size(48.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Filled.ContentCopy,
                            contentDescription = "Copy indicator",
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(18.dp)
                        )
                    }
                }
            }
            if (idx < minOf(result.iocs.size, 100) - 1) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            }
        }
    }
}
