package com.example.sentinel.feature.cases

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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.NotificationsNone
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.InputChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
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
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.example.R
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.FriendlyVerdictPill
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.repository.CaseRepository
import com.example.sentinel.domain.repository.EventRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.engine.cases.displayLabel
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.CaseSummary
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

enum class ActivityFilter(val labelRes: Int, val testTag: String) {
    ALL(R.string.activity_filter_all, "activity_filter_all"),
    FILES(R.string.activity_filter_files, "activity_filter_files"),
    LINKS(R.string.activity_filter_links, "activity_filter_links"),
    DEVICE(R.string.activity_filter_device, "activity_filter_device"),
    NETWORK(R.string.activity_filter_network, "activity_filter_network"),
    ALERTS(R.string.activity_filter_alerts, "activity_filter_alerts")
}

internal sealed class ActivityTimelineItem {
    abstract val stableKey: String
    abstract val timestampUtcMs: Long

    data class FileCheck(
        val record: FileAnalysisRecord
    ) : ActivityTimelineItem() {
        override val stableKey: String = "file_${record.id}"
        override val timestampUtcMs: Long = record.completedAtUtcMs ?: record.startedAtUtcMs
    }

    data class ModuleEvent(
        val event: SecurityEvent
    ) : ActivityTimelineItem() {
        override val stableKey: String = "event_${event.id}"
        override val timestampUtcMs: Long = event.occurredAtUtcMs
    }
}

data class ActivityUiState(
    val cases: List<CaseSummary> = emptyList(),
    val fileAnalyses: List<FileAnalysisRecord> = emptyList(),
    val events: List<SecurityEvent> = emptyList(),
    val selectedDateFilterIso: String? = null,
    val caseStatusBanner: String? = null
)

class CasesViewModel(
    private val caseRepository: CaseRepository,
    fileAnalysisRepository: FileAnalysisRepository,
    eventRepository: EventRepository
) : ViewModel() {

    private val dateFilterIso = MutableStateFlow<String?>(null)
    private val caseBanner = MutableStateFlow<String?>(null)

    val uiState: StateFlow<ActivityUiState> = combine(
        caseRepository.observeCases(),
        fileAnalysisRepository.observeRecentAnalyses(limit = 100),
        eventRepository.observeRecentEvents(limit = 100),
        dateFilterIso,
        caseBanner
    ) { cases, analyses, events, selectedDate, banner ->
        ActivityUiState(
            cases = cases,
            fileAnalyses = analyses,
            events = events,
            selectedDateFilterIso = selectedDate,
            caseStatusBanner = banner
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = ActivityUiState()
    )

    fun setDateFilter(localDateIso: String?) {
        dateFilterIso.value = localDateIso?.takeIf { it.isNotBlank() }
    }

    fun clearDateFilter() {
        dateFilterIso.value = null
    }

    fun clearCaseBanner() {
        caseBanner.value = null
    }

    fun createCase(
        title: String,
        severity: com.example.sentinel.engine.model.Severity,
        summary: String?,
        initialItem: com.example.sentinel.engine.cases.CaseEvidenceDraft? = null,
        onCreated: (String) -> Unit = {}
    ) {
        viewModelScope.launch {
            when (val res = caseRepository.createCase(title, severity, summary, initialItem)) {
                is com.example.sentinel.core.common.Outcome.Success -> {
                    caseBanner.value = if (initialItem != null) {
                        "Created case \"${res.value.title}\" with evidence snapshot."
                    } else {
                        "Created case \"${res.value.title}\"."
                    }
                    onCreated(res.value.id)
                }
                is com.example.sentinel.core.common.Outcome.Failure -> {
                    caseBanner.value = res.error.userMessage
                }
            }
        }
    }

    fun attachItemToCase(
        caseId: String,
        draft: com.example.sentinel.engine.cases.CaseEvidenceDraft,
        onCompleted: (String) -> Unit = {}
    ) {
        viewModelScope.launch {
            when (val res = caseRepository.attachItemToCase(caseId, draft)) {
                is com.example.sentinel.core.common.Outcome.Success -> {
                    caseBanner.value = when (res.value) {
                        is com.example.sentinel.engine.cases.CaseAttachmentResult.Attached ->
                            "Attached redacted evidence snapshot to case."
                        is com.example.sentinel.engine.cases.CaseAttachmentResult.AlreadyAttached ->
                            "This item is already attached to that case."
                    }
                    onCompleted(caseId)
                }
                is com.example.sentinel.core.common.Outcome.Failure -> {
                    caseBanner.value = res.error.userMessage
                }
            }
        }
    }

    companion object {
        fun factory(
            caseRepository: CaseRepository,
            fileAnalysisRepository: FileAnalysisRepository,
            eventRepository: EventRepository
        ): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T =
                    CasesViewModel(
                        caseRepository = caseRepository,
                        fileAnalysisRepository = fileAnalysisRepository,
                        eventRepository = eventRepository
                    ) as T
            }
    }
}

internal fun buildUnifiedTimeline(
    fileAnalyses: List<FileAnalysisRecord>,
    events: List<SecurityEvent>,
    selectedFilter: ActivityFilter,
    selectedDateIso: String? = null,
    zoneId: ZoneId = ZoneId.systemDefault()
): List<ActivityTimelineItem> {
    val fileItems = when (selectedFilter) {
        ActivityFilter.ALL, ActivityFilter.FILES -> fileAnalyses.map { ActivityTimelineItem.FileCheck(it) }
        ActivityFilter.ALERTS -> fileAnalyses
            .filter {
                it.verdict == Verdict.SUSPICIOUS ||
                    it.verdict == Verdict.LIKELY_MALICIOUS ||
                    it.verdict == Verdict.KNOWN_MALICIOUS
            }
            .map { ActivityTimelineItem.FileCheck(it) }
        ActivityFilter.LINKS, ActivityFilter.DEVICE, ActivityFilter.NETWORK -> emptyList()
    }

    // Deduplicate non-file events by (sourceModule, entityKind, entityRef) keeping latest event,
    // and never emit SourceModule.FILE events alongside FileAnalysisRecord rows.
    val dedupedNonFileEvents = events
        .filter { it.sourceModule != SourceModule.FILE }
        .sortedByDescending { it.occurredAtUtcMs }
        .distinctBy { event ->
            val ref = event.entityRef
            if (!ref.isNullOrBlank()) "${event.sourceModule.name}:${event.entityKind}:$ref" else event.id
        }

    val eventItems = dedupedNonFileEvents
        .filter { event ->
            when (selectedFilter) {
                ActivityFilter.ALL -> true
                ActivityFilter.FILES -> false
                ActivityFilter.LINKS -> event.sourceModule == SourceModule.URL
                ActivityFilter.DEVICE -> event.sourceModule == SourceModule.DEVICE
                ActivityFilter.NETWORK -> event.sourceModule == SourceModule.NETWORK
                ActivityFilter.ALERTS -> event.alertState == AlertState.OPEN
            }
        }
        .map { ActivityTimelineItem.ModuleEvent(it) }

    val combined = (fileItems + eventItems).sortedByDescending { it.timestampUtcMs }
    if (selectedDateIso.isNullOrBlank()) return combined

    return combined.filter { item ->
        Instant.ofEpochMilli(item.timestampUtcMs).atZone(zoneId).toLocalDate().toString() == selectedDateIso
    }
}

@Composable
fun CasesScreen(
    viewModel: CasesViewModel,
    onOpenAnalysisDetail: (String) -> Unit = {},
    onOpenScan: () -> Unit = {},
    onOpenLinkCheck: (scanId: String?) -> Unit = {},
    onOpenDeviceAudit: () -> Unit = {},
    onOpenNetwork: () -> Unit = {},
    onOpenCaseDetail: (String) -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    var selectedFilter by remember { mutableStateOf(ActivityFilter.ALL) }
    var showCreateCaseDialog by remember { mutableStateOf(false) }
    val layout = LocalSentinelLayout.current

    if (showCreateCaseDialog) {
        AddToCaseDialog(
            existingCases = state.cases,
            draft = null,
            onAttachToExisting = { showCreateCaseDialog = false },
            onCreateNewCase = { title, severity, summary ->
                showCreateCaseDialog = false
                viewModel.createCase(
                    title = title,
                    severity = severity,
                    summary = summary,
                    initialItem = null,
                    onCreated = onOpenCaseDetail
                )
            },
            onDismiss = { showCreateCaseDialog = false }
        )
    }

    val timelineItems = remember(state.fileAnalyses, state.events, selectedFilter, state.selectedDateFilterIso) {
        buildUnifiedTimeline(
            fileAnalyses = state.fileAnalyses,
            events = state.events,
            selectedFilter = selectedFilter,
            selectedDateIso = state.selectedDateFilterIso
        )
    }

    val groupedTimeline = remember(timelineItems) {
        timelineItems.groupBy { item ->
            SentinelCopy.friendlyDateGroup(item.timestampUtcMs)
        }
    }

    fun handleEventClick(event: SecurityEvent) {
        when (event.sourceModule) {
            SourceModule.URL -> onOpenLinkCheck(event.entityRef)
            SourceModule.DEVICE -> onOpenDeviceAudit()
            SourceModule.NETWORK -> onOpenNetwork()
            SourceModule.FILE -> event.entityRef?.let(onOpenAnalysisDetail)
            SourceModule.SYSTEM, SourceModule.INTEL, SourceModule.CASE -> Unit
        }
    }

    val showCasesPane = state.cases.isNotEmpty()

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("cases_screen"),
        contentPadding = layout.screenPadding,
        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
    ) {
        // Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(modifier = Modifier.weight(1f)) {
                    PageHeader(
                        title = stringResource(R.string.activity_title),
                        subtitle = stringResource(R.string.activity_subtitle)
                    )
                }
                OutlinedButton(
                    onClick = { showCreateCaseDialog = true },
                    modifier = Modifier.testTag("cases_new_case_button")
                ) {
                    Icon(
                        imageVector = Icons.Filled.CreateNewFolder,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("New case")
                }
            }
        }

        if (layout.useTwoColumnContent && showCasesPane) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                ) {
                    Column(
                        modifier = Modifier.weight(1.35f),
                        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                    ) {
                        ActivityFilterRow(
                            selectedFilter = selectedFilter,
                            onSelectFilter = { selectedFilter = it }
                        )
                        state.selectedDateFilterIso?.let { dateIso ->
                            ActiveDateFilterChip(
                                localDateIso = dateIso,
                                onClear = viewModel::clearDateFilter
                            )
                        }
                        if (timelineItems.isEmpty()) {
                            ActivityEmptyState(
                                selectedFilter = selectedFilter,
                                onOpenScan = onOpenScan,
                                onOpenLinkCheck = { onOpenLinkCheck(null) },
                                onOpenDeviceAudit = onOpenDeviceAudit,
                                onOpenNetwork = onOpenNetwork
                            )
                        } else {
                            groupedTimeline.forEach { (dateGroup, itemsInGroup) ->
                                DateGroupHeading(dateGroup = dateGroup)
                                itemsInGroup.forEach { item ->
                                    when (item) {
                                        is ActivityTimelineItem.FileCheck -> ActivityFileTimelineCard(
                                            record = item.record,
                                            onClick = { onOpenAnalysisDetail(item.record.id) }
                                        )
                                        is ActivityTimelineItem.ModuleEvent -> ActivityEventCard(
                                            event = item.event,
                                            onClick = { handleEventClick(item.event) }
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Column(
                        modifier = Modifier.weight(0.85f),
                        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                    ) {
                        SectionHeading(title = stringResource(R.string.activity_investigations_title))
                        state.cases.forEach { item ->
                            SavedCaseCard(
                                item = item,
                                onClick = { onOpenCaseDetail(item.id) }
                            )
                        }
                    }
                }
            }
        } else {
            // Category Filter Chips
            item {
                ActivityFilterRow(
                    selectedFilter = selectedFilter,
                    onSelectFilter = { selectedFilter = it }
                )
            }

            state.selectedDateFilterIso?.let { dateIso ->
                item {
                    ActiveDateFilterChip(
                        localDateIso = dateIso,
                        onClear = viewModel::clearDateFilter
                    )
                }
            }

            // Unified Chronological Date-Grouped Timeline
            if (timelineItems.isEmpty()) {
                item {
                    ActivityEmptyState(
                        selectedFilter = selectedFilter,
                        onOpenScan = onOpenScan,
                        onOpenLinkCheck = { onOpenLinkCheck(null) },
                        onOpenDeviceAudit = onOpenDeviceAudit,
                        onOpenNetwork = onOpenNetwork
                    )
                }
            } else {
                groupedTimeline.forEach { (dateGroup, itemsInGroup) ->
                    item(key = "group_$dateGroup") {
                        DateGroupHeading(dateGroup = dateGroup)
                    }
                    items(itemsInGroup, key = { it.stableKey }) { item ->
                        when (item) {
                            is ActivityTimelineItem.FileCheck -> ActivityFileTimelineCard(
                                record = item.record,
                                onClick = { onOpenAnalysisDetail(item.record.id) }
                            )
                            is ActivityTimelineItem.ModuleEvent -> ActivityEventCard(
                                event = item.event,
                                onClick = { handleEventClick(item.event) }
                            )
                        }
                    }
                }
            }

            // Only show Saved Investigations when real saved cases exist (no unfinished placeholder)
            if (showCasesPane) {
                item {
                    Spacer(modifier = Modifier.height(4.dp))
                    SectionHeading(title = stringResource(R.string.activity_investigations_title))
                }
                items(state.cases, key = { "case_${it.id}" }) { item ->
                    SavedCaseCard(
                        item = item,
                        onClick = { onOpenCaseDetail(item.id) }
                    )
                }
            }
        }
    }
}

@Composable
private fun ActivityFilterRow(
    selectedFilter: ActivityFilter,
    onSelectFilter: (ActivityFilter) -> Unit
) {
    LazyRow(
        modifier = Modifier.testTag("activity_filter_row"),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(ActivityFilter.entries) { filter ->
            FilterChip(
                selected = selectedFilter == filter,
                onClick = { onSelectFilter(filter) },
                label = { Text(stringResource(filter.labelRes)) },
                modifier = Modifier.testTag(filter.testTag)
            )
        }
    }
}

@Composable
private fun ActiveDateFilterChip(
    localDateIso: String,
    onClear: () -> Unit
) {
    val label = remember(localDateIso) {
        runCatching {
            val d = LocalDate.parse(localDateIso)
            DateTimeFormatter.ofPattern("EEE, MMM d, yyyy", Locale.US).format(d)
        }.getOrDefault(localDateIso)
    }
    InputChip(
        selected = true,
        onClick = onClear,
        label = { Text("Date: $label") },
        trailingIcon = {
            Icon(
                imageVector = Icons.Filled.Close,
                contentDescription = "Clear date filter",
                modifier = Modifier.size(16.dp)
            )
        },
        modifier = Modifier.testTag("activity_date_filter_chip")
    )
}

@Composable
private fun DateGroupHeading(dateGroup: String) {
    Text(
        text = dateGroup,
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier
            .padding(top = 4.dp)
            .semantics { heading() }
    )
}

@Composable
private fun ActivityEmptyState(
    selectedFilter: ActivityFilter,
    onOpenScan: () -> Unit,
    onOpenLinkCheck: () -> Unit,
    onOpenDeviceAudit: () -> Unit,
    onOpenNetwork: () -> Unit
) {
    val (emptyTitle, emptyBody, actionLabel, onAction) = when (selectedFilter) {
        ActivityFilter.ALL -> Quadruple(
            stringResource(R.string.activity_empty_title),
            stringResource(R.string.activity_empty_body),
            stringResource(R.string.home_action_check_file),
            onOpenScan
        )
        ActivityFilter.FILES -> Quadruple(
            "No files checked yet",
            "Choose a file in Scan to inspect it privately on your phone.",
            stringResource(R.string.home_action_check_file),
            onOpenScan
        )
        ActivityFilter.LINKS -> Quadruple(
            "No link checks yet",
            "Check any web link or QR payload offline in Link checking to record it here.",
            "Check a link",
            onOpenLinkCheck
        )
        ActivityFilter.DEVICE -> Quadruple(
            "No device checks yet",
            "Run a device security check to review installed apps, permissions, and basic Android settings.",
            "Check my device",
            onOpenDeviceAudit
        )
        ActivityFilter.NETWORK -> Quadruple(
            "No network activity yet",
            "DNS policy checks and blocked domain matches from Network protection will appear here.",
            "Open network protection",
            onOpenNetwork
        )
        ActivityFilter.ALERTS -> Quadruple(
            "No security alerts",
            "Any file, link, or device check that needs a closer look will appear here.",
            null,
            null
        )
    }

    FriendlyEmptyState(
        icon = Icons.Filled.History,
        title = emptyTitle,
        body = emptyBody,
        actionLabel = actionLabel,
        onAction = onAction
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SavedCaseCard(
    item: CaseSummary,
    onClick: () -> Unit = {}
) {
    val colors = LocalSentinelColors.current
    SentinelCard(
        onClick = onClick,
        modifier = Modifier.testTag("saved_case_card_${item.id}")
    ) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                text = item.title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier
                    .align(Alignment.CenterVertically)
                    .padding(end = 8.dp)
            )
            StatusPill(
                text = item.status.displayLabel(),
                backgroundColor = colors.mutedBg,
                contentColor = colors.mutedFg,
                modifier = Modifier.align(Alignment.CenterVertically)
            )
        }
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "${item.itemCount} saved item(s) · Updated ${SentinelCopy.friendlyDate(item.updatedAtUtcMs)}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun ActivityFileTimelineCard(
    record: FileAnalysisRecord,
    onClick: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val isAlert = record.verdict == Verdict.SUSPICIOUS ||
        record.verdict == Verdict.LIKELY_MALICIOUS ||
        record.verdict == Verdict.KNOWN_MALICIOUS

    SentinelCard(
        onClick = onClick,
        modifier = Modifier.testTag("activity_file_card_${record.id}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (isAlert) colors.warningBg else MaterialTheme.colorScheme.surfaceVariant),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Filled.InsertDriveFile,
                    contentDescription = null,
                    tint = if (isAlert) colors.warningFg else MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (isAlert) "File alert" else "File checked",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (isAlert) colors.warningFg else MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = record.sample.firstOriginalName ?: "Unnamed file",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = "${SentinelCopy.layeredFileTypeTitle(record.effectiveLayeredClassification())} · ${
                        SentinelCopy.friendlyDate(record.completedAtUtcMs ?: record.startedAtUtcMs)
                    }",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
            Icon(
                imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = "Open file result",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            FriendlyVerdictPill(verdict = record.verdict)
            if (record.sample.storedPath.isNullOrBlank()) {
                StatusPill(
                    text = "History only",
                    backgroundColor = colors.mutedBg,
                    contentColor = colors.mutedFg
                )
            }
        }
    }
}

@Composable
private fun ActivityEventCard(
    event: SecurityEvent,
    onClick: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val isAlert = event.alertState == AlertState.OPEN
    val (categoryLabel, iconVector) = when (event.sourceModule) {
        SourceModule.URL -> "Link checked" to Icons.Filled.Link
        SourceModule.DEVICE -> "Device check" to Icons.Filled.PhoneAndroid
        SourceModule.NETWORK -> "Network activity" to Icons.Filled.Language
        else -> "Security event" to Icons.Filled.NotificationsNone
    }

    SentinelCard(
        onClick = onClick,
        modifier = Modifier.testTag("activity_event_card_${event.id}")
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(if (isAlert) colors.warningBg else MaterialTheme.colorScheme.surfaceVariant),
                contentAlignment = Alignment.Center
            ) {
                Icon(
                    imageVector = if (isAlert) Icons.Filled.Warning else iconVector,
                    contentDescription = null,
                    tint = if (isAlert) colors.warningFg else MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp)
                )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = categoryLabel,
                    style = MaterialTheme.typography.labelMedium,
                    color = if (isAlert) colors.warningFg else MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = event.summary,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = SentinelCopy.friendlyDate(event.occurredAtUtcMs),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Icon(
                imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                contentDescription = "Open $categoryLabel",
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp)
            )
        }
        if (isAlert) {
            Spacer(modifier = Modifier.height(8.dp))
            StatusPill(
                text = "Needs review",
                backgroundColor = colors.warningBg,
                contentColor = colors.warningFg
            )
        }
    }
}

private data class Quadruple<A, B, C, D>(
    val first: A,
    val second: B,
    val third: C,
    val fourth: D
)
