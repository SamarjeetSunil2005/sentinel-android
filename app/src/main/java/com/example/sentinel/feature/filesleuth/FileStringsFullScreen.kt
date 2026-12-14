package com.example.sentinel.feature.filesleuth

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Info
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
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.sentinel.core.common.SentinelFormatters
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.core.designsystem.StringDensityStripChart
import com.example.sentinel.engine.file.StringDensityCalculator
import com.example.sentinel.engine.file.StringEncoding
import com.example.sentinel.engine.file.StringQuality
import kotlinx.coroutines.launch

private enum class StringsSortOrder(val label: String, val testTag: String) {
    OFFSET("Offset", "strings_sort_offset"),
    LENGTH("Longest", "strings_sort_length"),
    OCCURRENCES("Frequency", "strings_sort_freq")
}

private const val STRINGS_PAGE_SIZE = 50

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FileStringsFullScreen(
    analysisId: String,
    viewModel: FileSleuthViewModel,
    onNavigateBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val recordFlow = remember(analysisId) { viewModel.observeAnalysisById(analysisId) }
    val record by recordFlow.collectAsStateWithLifecycle()
    val workbenchStates by viewModel.workbenchStates.collectAsStateWithLifecycle()
    val workbenchState = workbenchStates[analysisId] ?: FileWorkbenchUiState()
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    var searchQuery by rememberSaveable { mutableStateOf("") }
    var minLength by rememberSaveable { mutableIntStateOf(4) }
    var selectedEncodingName by rememberSaveable { mutableStateOf<String?>(null) }
    var showRawLowConfidence by rememberSaveable { mutableStateOf(false) }
    var sortOrder by rememberSaveable { mutableStateOf(StringsSortOrder.OFFSET) }
    var visibleLimit by rememberSaveable { mutableIntStateOf(STRINGS_PAGE_SIZE) }
    var selectedBucketIndex by rememberSaveable { mutableStateOf<Int?>(null) }

    val selectedEncoding = remember(selectedEncodingName) {
        selectedEncodingName?.let { name -> StringEncoding.entries.firstOrNull { it.name == name } }
    }

    LaunchedEffect(record?.id, workbenchState.snapshot == null) {
        val current = record ?: return@LaunchedEffect
        if (workbenchState.snapshot == null &&
            !workbenchState.isLoading &&
            !current.sample.storedPath.isNullOrBlank()
        ) {
            viewModel.loadWorkbench(current, minLength)
        }
    }

    fun copyToClipboard(label: String, text: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        clipboard?.setPrimaryClip(ClipData.newPlainText(label, text))
        scope.launch {
            snackbarHostState.showSnackbar("Copied $label")
        }
    }

    Scaffold(
        modifier = modifier
            .fillMaxSize()
            .testTag("file_strings_full_screen"),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            SentinelSubScreenTopBar(
                title = "Extracted strings",
                subtitle = record?.sample?.firstOriginalName ?: "File inspection",
                onNavigateBack = onNavigateBack,
                backTestTag = "strings_full_back_button"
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
                    title = "File analysis unavailable",
                    body = "This file check may have been removed.",
                    actionLabel = "Back",
                    onAction = onNavigateBack
                )
            }
            return@Scaffold
        }

        val result = workbenchState.snapshot?.stringsResult
        if (workbenchState.isLoading && result == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
                    .padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                CircularProgressIndicator()
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = "Extracting readable strings safely…",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            return@Scaffold
        }

        if (result == null) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .consumeWindowInsets(innerPadding)
                    .padding(layout.horizontalPadding)
            ) {
                FriendlyEmptyState(
                    icon = Icons.Filled.Info,
                    title = "Strings unavailable",
                    body = workbenchState.errorMessage
                        ?: "The quarantined file copy is no longer present. Re-import the file to inspect extracted strings.",
                    actionLabel = "Back",
                    onAction = onNavigateBack
                )
            }
            return@Scaffold
        }

        val densityProfile = remember(result, showRawLowConfidence) {
            StringDensityCalculator.calculate(
                result = result,
                includeLowConfidence = showRawLowConfidence
            )
        }
        val selectedBucket = selectedBucketIndex?.let { idx -> densityProfile.buckets.getOrNull(idx) }

        val filtered = remember(result.strings, searchQuery, selectedEncoding, showRawLowConfidence, sortOrder, selectedBucket) {
            val q = searchQuery.trim()
            val base = result.strings.filter { item ->
                val qualityOk = showRawLowConfidence || item.quality == StringQuality.HIGH_CONFIDENCE
                val encodingOk = selectedEncoding == null || item.encoding == selectedEncoding
                val queryOk = q.isEmpty() || item.value.contains(q, ignoreCase = true)
                val rangeOk = selectedBucket == null || selectedBucket.containsOffset(item.offset)
                qualityOk && encodingOk && queryOk && rangeOk
            }
            when (sortOrder) {
                StringsSortOrder.OFFSET -> base.sortedBy { it.offset }
                StringsSortOrder.LENGTH -> base.sortedByDescending { it.value.length }
                StringsSortOrder.OCCURRENCES -> base.sortedByDescending { it.occurrenceCount }
            }
        }
        val visibleItems = remember(filtered, visibleLimit) {
            filtered.take(visibleLimit)
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .testTag("strings_full_list"),
            contentPadding = PaddingValues(
                start = layout.horizontalPadding,
                end = layout.horizontalPadding,
                top = 8.dp,
                bottom = layout.verticalPadding
            ),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (result.truncatedByStringCap || result.truncatedByByteCap) {
                item {
                    val noticeText = if (result.truncatedByStringCap) {
                        "Showing the first ${result.maxStringsLimit} extracted strings. The safety extraction limit was reached."
                    } else {
                        "Scanned the first ${SentinelFormatters.formatBytes(result.bytesScanned)} of ${SentinelFormatters.formatBytes(result.totalFileBytes)}. The byte scan limit was reached."
                    }
                    InformationalNotice(
                        text = noticeText,
                        modifier = Modifier.testTag("strings_full_cap_notice")
                    )
                }
            }

            item {
                SentinelCard {
                    OutlinedTextField(
                        value = searchQuery,
                        onValueChange = {
                            searchQuery = it
                            visibleLimit = STRINGS_PAGE_SIZE
                        },
                        placeholder = { Text("Search extracted strings") },
                        leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                        trailingIcon = {
                            if (searchQuery.isNotEmpty()) {
                                IconButton(
                                    onClick = { searchQuery = "" },
                                    modifier = Modifier.testTag("strings_full_search_clear")
                                ) {
                                    Icon(Icons.Filled.Close, contentDescription = "Clear search")
                                }
                            }
                        },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("strings_full_search")
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf(4, 6, 8, 12).forEach { len ->
                            FilterChip(
                                selected = minLength == len,
                                onClick = {
                                    minLength = len
                                    visibleLimit = STRINGS_PAGE_SIZE
                                    viewModel.loadWorkbench(current, len)
                                },
                                label = { Text("Min $len") },
                                modifier = Modifier.testTag("strings_full_minlen_$len")
                            )
                        }
                        FilterChip(
                            selected = selectedEncoding == null,
                            onClick = {
                                selectedEncodingName = null
                                visibleLimit = STRINGS_PAGE_SIZE
                            },
                            label = { Text("All encodings") },
                            modifier = Modifier.testTag("strings_full_enc_all")
                        )
                        StringEncoding.entries.forEach { enc ->
                            FilterChip(
                                selected = selectedEncoding == enc,
                                onClick = {
                                    selectedEncodingName = if (selectedEncoding == enc) null else enc.name
                                    visibleLimit = STRINGS_PAGE_SIZE
                                },
                                label = { Text(enc.label) },
                                modifier = Modifier.testTag("strings_full_enc_${enc.name.lowercase()}")
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(6.dp))

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Sort:",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        StringsSortOrder.entries.forEach { order ->
                            FilterChip(
                                selected = sortOrder == order,
                                onClick = { sortOrder = order },
                                label = { Text(order.label) },
                                modifier = Modifier.testTag(order.testTag)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(6.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                            Text(
                                text = "Include raw / low-confidence runs",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "${result.highConfidenceCount} readable · ${result.lowConfidenceCount} raw/noisy",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = showRawLowConfidence,
                            onCheckedChange = {
                                showRawLowConfidence = it
                                visibleLimit = STRINGS_PAGE_SIZE
                            },
                            modifier = Modifier.testTag("strings_full_raw_toggle")
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    StringDensityStripChart(
                        profile = densityProfile,
                        selectedBucketIndex = selectedBucketIndex,
                        onSelectBucket = {
                            selectedBucketIndex = it
                            visibleLimit = STRINGS_PAGE_SIZE
                        }
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "Showing ${visibleItems.size} of ${filtered.size} matching",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (visibleItems.isNotEmpty()) {
                            OutlinedButton(
                                onClick = {
                                    val joined = visibleItems.joinToString("\n") { it.value }
                                    copyToClipboard("${visibleItems.size} visible strings", joined)
                                },
                                modifier = Modifier.testTag("strings_full_copy_visible_button")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("Copy visible")
                            }
                        }
                    }
                }
            }

            if (visibleItems.isEmpty()) {
                item {
                    FriendlyEmptyState(
                        icon = Icons.Filled.Search,
                        title = "No matching strings",
                        body = if (!showRawLowConfidence && result.lowConfidenceCount > 0) {
                            "No readable strings matched your filter. Enable \"Include raw / low-confidence runs\" above to inspect ${result.lowConfidenceCount} noisy binary run(s)."
                        } else {
                            "Try shortening your search query or clearing an encoding filter."
                        }
                    )
                }
            } else {
                itemsIndexed(
                    items = visibleItems,
                    key = { idx, item -> "${item.encoding.name}_${item.offset}_$idx" }
                ) { idx, item ->
                    SentinelCard(modifier = Modifier.testTag("strings_full_item_$idx")) {
                        Text(
                            text = item.value,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 4,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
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
                                    style = MaterialTheme.typography.labelSmall.copy(
                                        fontFamily = JetBrainsMonoFontFamily
                                    ),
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
                            IconButton(
                                onClick = { copyToClipboard("Extracted string", item.value) },
                                modifier = Modifier
                                    .size(48.dp)
                                    .testTag("strings_full_copy_$idx")
                            ) {
                                Icon(
                                    imageVector = Icons.Filled.ContentCopy,
                                    contentDescription = "Copy string",
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(18.dp)
                                )
                            }
                        }
                    }
                }

                if (filtered.size > visibleItems.size) {
                    item {
                        Button(
                            onClick = { visibleLimit += STRINGS_PAGE_SIZE },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("strings_full_load_more_button")
                        ) {
                            Text("Load more (${filtered.size - visibleItems.size} remaining)")
                        }
                    }
                }
            }
        }
    }
}
