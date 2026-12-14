package com.example.sentinel.feature.phishlens

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.draw.clip
import com.example.sentinel.core.designsystem.ChartSegment
import com.example.sentinel.core.designsystem.CheckCoverageRow
import com.example.sentinel.core.designsystem.DiagramTokenBox
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.FriendlyEmptyState
import com.example.sentinel.core.designsystem.FriendlyVerdictPill
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SegmentedDistributionBar
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.core.designsystem.SentinelSubScreenTopBar
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.url.QrPayloadInspection
import com.example.sentinel.engine.url.RedirectHop
import com.example.sentinel.engine.url.SignalProvenance
import com.example.sentinel.engine.url.UrlExplainabilityBuilder
import com.example.sentinel.engine.url.UrlScanRecord
import com.example.sentinel.engine.url.UrlScanSource

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun PhishLensScreen(
    viewModel: PhishLensViewModel,
    onNavigateBack: (() -> Unit)? = null,
    onOpenQrCamera: (() -> Unit)? = null,
    onAddToCase: ((UrlScanRecord) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val layout = LocalSentinelLayout.current
    val colors = LocalSentinelColors.current
    val context = LocalContext.current

    var showSafeFetchConsent by remember { mutableStateOf(false) }
    var techExpanded by remember { mutableStateOf(false) }
    var showAllRecentScans by remember { mutableStateOf(false) }
    var cameraPermissionMessage by remember { mutableStateOf<String?>(null) }

    val qrPhotoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia()
    ) { uri ->
        if (uri != null) {
            viewModel.decodeQrFromImageUri(uri.toString())
        }
    }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted && onOpenQrCamera != null) {
            onOpenQrCamera()
        } else {
            cameraPermissionMessage = if (granted) {
                "Camera permission granted. Open the live QR scanner to scan with your camera."
            } else {
                "Camera permission was not granted. You can still choose a QR image from your photos or paste QR text below."
            }
        }
    }

    if (showSafeFetchConsent) {
        AlertDialog(
            onDismissRequest = { showSafeFetchConsent = false },
            title = { Text("Inspect live destination?") },
            text = {
                Text(
                    "Sentinel will send one privacy-hardened network request to follow redirects (up to 5 hops) and inspect headers.\n\n" +
                        "• Sends no cookies, login info, or browser history.\n" +
                        "• Blocks private, local Wi-Fi, and device network addresses automatically.\n" +
                        "• Never executes scripts or loads images.\n" +
                        "• The remote server will see your device IP address and the requested URL."
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showSafeFetchConsent = false
                        viewModel.analyzeCurrentLinkWithSafeFetch()
                    },
                    modifier = Modifier.testTag("safefetch_confirm_button")
                ) {
                    Text("Inspect safely")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { showSafeFetchConsent = false },
                    modifier = Modifier.testTag("safefetch_cancel_button")
                ) {
                    Text("Cancel")
                }
            }
        )
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        contentWindowInsets = WindowInsets.safeDrawing,
        topBar = {
            if (onNavigateBack != null) {
                SentinelSubScreenTopBar(
                    title = "Link & QR checking",
                    subtitle = "Inspect web links and QR payloads offline",
                    onNavigateBack = onNavigateBack,
                    backTestTag = "phishlens_back_button",
                    actions = {
                        val activeScan = state.activeScan
                        if (activeScan != null && onAddToCase != null) {
                            IconButton(
                                onClick = { onAddToCase(activeScan) },
                                modifier = Modifier.testTag("phishlens_add_to_case_button")
                            ) {
                                Icon(
                                    imageVector = androidx.compose.material.icons.Icons.Filled.CreateNewFolder,
                                    contentDescription = "Add link check to case"
                                )
                            }
                        }
                    }
                )
            }
        }
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .testTag("phishlens_screen"),
            contentPadding = if (onNavigateBack != null) {
                PaddingValues(
                    start = layout.horizontalPadding,
                    end = layout.horizontalPadding,
                    top = 8.dp,
                    bottom = layout.verticalPadding
                )
            } else {
                layout.screenPadding
            },
            verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
        ) {
            if (onNavigateBack == null) {
                item {
                    PageHeader(
                        title = "Check a link",
                        subtitle = "Inspect web links and QR codes offline before you open them.",
                        leadingIcon = Icons.Filled.Link
                    )
                }
            }

            // Mode selector
            item {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    PhishLensMode.entries.forEach { m ->
                        FilterChip(
                            selected = state.mode == m,
                            onClick = { viewModel.setMode(m) },
                            label = { Text(m.label) },
                            modifier = Modifier.testTag(m.testTag)
                        )
                    }
                }
            }

            // Banners
            state.errorMessage?.let { err ->
                item {
                    SentinelCard(
                        containerColor = colors.criticalBg,
                        borderColor = colors.criticalFg.copy(alpha = 0.25f)
                    ) {
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.criticalFg
                        )
                    }
                }
            }

            state.statusBanner?.let { msg ->
                item {
                    SentinelCard(
                        containerColor = colors.infoBg,
                        borderColor = colors.infoFg.copy(alpha = 0.22f)
                    ) {
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.infoFg
                        )
                    }
                }
            }

            if (state.mode == PhishLensMode.LINK) {
                item {
                    LinkInputCard(
                        urlInput = state.urlInput,
                        isChecking = state.isChecking,
                        isLiveFetching = state.isLiveFetching,
                        onUrlChange = { viewModel.onUrlInputChange(it, UrlScanSource.MANUAL_INPUT) },
                        onPasteClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                            val clipText = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                            if (clipText.isNotBlank()) {
                                viewModel.onUrlInputChange(clipText.trim(), UrlScanSource.CLIPBOARD_PASTE)
                            }
                        },
                        onCheckOffline = { viewModel.analyzeCurrentLinkOffline() },
                        onRequestSafeFetch = { showSafeFetchConsent = true }
                    )
                }

                state.activeScan?.let { scan ->
                    urlScanResultItems(
                        scan = scan,
                        techExpanded = techExpanded,
                        onToggleTech = { techExpanded = !techExpanded }
                    )
                }
            } else {
                item {
                    QrInspectorCard(
                        qrInput = state.qrInput,
                        cameraNotice = cameraPermissionMessage,
                        onQrInputChange = { viewModel.onQrInputChange(it) },
                        onInspectQr = { viewModel.inspectQrPayload() },
                        onRequestCameraScan = {
                            if (onOpenQrCamera != null) {
                                onOpenQrCamera()
                            } else {
                                val granted = ContextCompat.checkSelfPermission(
                                    context,
                                    Manifest.permission.CAMERA
                                ) == PackageManager.PERMISSION_GRANTED
                                if (granted) {
                                    cameraPermissionMessage =
                                        "Camera permission is granted. You can choose a QR image or paste QR payload text below."
                                } else {
                                    cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                                }
                            }
                        },
                        onPickQrImage = {
                            qrPhotoPickerLauncher.launch(
                                PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                            )
                        }
                    )
                }

                state.activeQrInspection?.let { inspection ->
                    item {
                        QrInspectionResultCard(
                            inspection = inspection,
                            onCheckEmbeddedLink = { url ->
                                viewModel.prefillLink(url, UrlScanSource.QR_PAYLOAD)
                                viewModel.analyzeCurrentLinkOffline()
                            }
                        )
                    }
                }
            }

            // Recent checked links
            item {
                SectionHeading(
                    title = if (state.recentScans.isEmpty()) {
                        "Recent link checks"
                    } else {
                        "Recent link checks (${state.recentScans.size})"
                    }
                )
            }

            if (state.recentScans.isEmpty()) {
                item {
                    FriendlyEmptyState(
                        icon = Icons.Filled.Link,
                        title = "No links checked yet",
                        body = "Paste a web link above or share a link to Sentinel from another app to inspect it safely."
                    )
                }
            } else {
                val visibleScans = if (showAllRecentScans) state.recentScans else state.recentScans.take(5)
                items(visibleScans, key = { it.id }) { scan ->
                    RecentUrlScanRow(
                        scan = scan,
                        onSelect = { viewModel.selectScan(scan) },
                        onDelete = { viewModel.deleteScan(scan.id) }
                    )
                }
                if (state.recentScans.size > 5) {
                    item {
                        OutlinedButton(
                            onClick = { showAllRecentScans = !showAllRecentScans },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("phishlens_show_all_recent_button")
                        ) {
                            Text(
                                if (showAllRecentScans) {
                                    "Show latest 5 link checks"
                                } else {
                                    "View all ${state.recentScans.size} link checks"
                                }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LinkInputCard(
    urlInput: String,
    isChecking: Boolean,
    isLiveFetching: Boolean,
    onUrlChange: (String) -> Unit,
    onPasteClick: () -> Unit,
    onCheckOffline: () -> Unit,
    onRequestSafeFetch: () -> Unit
) {
    SentinelCard {
        OutlinedTextField(
            value = urlInput,
            onValueChange = onUrlChange,
            label = { Text("Web link (URL)") },
            placeholder = { Text("https://example.com/...") },
            singleLine = false,
            maxLines = 3,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("phishlens_url_input")
        )

        Spacer(modifier = Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = onPasteClick,
                enabled = !isChecking,
                modifier = Modifier
                    .weight(1f)
                    .testTag("phishlens_paste_button")
            ) {
                Icon(Icons.Filled.ContentPaste, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Paste")
            }
            Button(
                onClick = onCheckOffline,
                enabled = !isChecking && urlInput.isNotBlank(),
                modifier = Modifier
                    .weight(1.4f)
                    .testTag("phishlens_check_button")
            ) {
                if (isChecking && !isLiveFetching) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(modifier = Modifier.width(8.dp))
                } else {
                    Icon(Icons.Filled.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                }
                Text("Check offline")
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        OutlinedButton(
            onClick = onRequestSafeFetch,
            enabled = !isChecking && urlInput.isNotBlank(),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("phishlens_safefetch_button")
        ) {
            if (isLiveFetching) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Inspecting destination…")
            } else {
                Icon(Icons.Filled.Public, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("Inspect live destination (opt-in)")
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        InformationalNotice(
            text = "Offline checks never contact the website. Sentinel only reads your clipboard when you tap Paste.",
            icon = Icons.Filled.Lock
        )
    }
}

private fun LazyListScope.urlScanResultItems(
    scan: UrlScanRecord,
    techExpanded: Boolean,
    onToggleTech: () -> Unit
) {
    item(key = "url_verdict_${scan.id}") {
        val colors = LocalSentinelColors.current
        val (bannerBg, bannerBorder) = when (scan.verdict) {
            Verdict.NOT_FLAGGED -> colors.positiveBg to colors.positiveFg.copy(alpha = 0.22f)
            Verdict.SUSPICIOUS -> colors.warningBg to colors.warningFg.copy(alpha = 0.25f)
            Verdict.LIKELY_MALICIOUS, Verdict.KNOWN_MALICIOUS ->
                colors.criticalBg to colors.criticalFg.copy(alpha = 0.25f)
            Verdict.UNDETERMINED -> colors.mutedBg to MaterialTheme.colorScheme.outlineVariant
        }

        SentinelCard(
            containerColor = bannerBg,
            borderColor = bannerBorder,
            modifier = Modifier.testTag("phishlens_result_section")
        ) {
            FriendlyVerdictPill(verdict = scan.verdict)
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = when (scan.verdict) {
                    Verdict.NOT_FLAGGED -> "No warning signs found"
                    Verdict.SUSPICIOUS -> "Suspicious link traits detected"
                    Verdict.LIKELY_MALICIOUS -> "High-risk phishing indicators"
                    Verdict.KNOWN_MALICIOUS -> "Matched security blocklist"
                    Verdict.UNDETERMINED -> "Could not fully inspect link"
                },
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = when (scan.verdict) {
                    Verdict.NOT_FLAGGED -> "Offline checks did not spot common phishing tricks on '${scan.displayHost}'. This does not guarantee a website is safe."
                    Verdict.SUSPICIOUS, Verdict.LIKELY_MALICIOUS, Verdict.KNOWN_MALICIOUS ->
                        "Review the warnings below before visiting '${scan.displayHost}'. Never enter passwords or payment codes if you are unsure."
                    Verdict.UNDETERMINED -> "Please verify the full link text and try again."
                },
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
    }

    // Explainability panel (V5) — "Why this link got this result"
    item(key = "url_explainability_${scan.id}") {
        UrlExplainabilityCard(scan = scan)
    }

    // URL Structure Breakdown Diagram
    item(key = "url_structure_${scan.id}") {
        UrlStructureDiagramCard(scan = scan)
    }

    // Domain & Reputation Indicators Visual Strip
    item(key = "url_indicators_${scan.id}") {
        UrlIndicatorsOverviewCard(scan = scan)
    }

    if (scan.findings.isNotEmpty()) {
        item(key = "url_findings_header_${scan.id}") {
            SectionHeading(title = "What we found (${scan.findings.size})")
        }
        items(scan.findings, key = { "url_finding_${it.id}" }) { finding ->
            UrlFindingCard(finding = finding)
        }
    }

    val sf = scan.safeFetchSummary
    if (sf != null) {
        item(key = "url_live_summary_${scan.id}") {
            val colors = LocalSentinelColors.current
            SentinelCard(modifier = Modifier.testTag("phishlens_live_summary_card")) {
                Text(
                    text = "Live destination summary",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(6.dp))
                when {
                    sf.blockedByPolicy -> {
                        Text(
                            text = sf.blockReason ?: "Blocked by SafeFetcher network safety policy.",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.infoFg
                        )
                    }
                    sf.errorMessage != null -> {
                        Text(
                            text = sf.errorMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    else -> {
                        sf.finalHost?.let { KeyValueLine("Final website", it, monospaceValue = true) }
                        sf.httpStatusCode?.let { KeyValueLine("HTTP status", it.toString(), monospaceValue = true) }
                        sf.contentType?.let { KeyValueLine("Content type", it, monospaceValue = true) }
                        sf.pageTitle?.let { KeyValueLine("Page title", it) }
                        KeyValueLine("Redirects followed", "${(sf.redirectChain.size - 1).coerceAtLeast(0)}")
                    }
                }

                if (sf.redirectChain.isNotEmpty()) {
                    HorizontalDivider(
                        modifier = Modifier.padding(vertical = 10.dp),
                        color = MaterialTheme.colorScheme.outlineVariant
                    )
                    RedirectChainTimeline(hops = sf.redirectChain)
                }
            }
        }
    } else {
        item(key = "url_live_empty_${scan.id}") {
            SentinelCard(modifier = Modifier.testTag("phishlens_live_empty_notice")) {
                InformationalNotice(
                    text = "Offline check only — no network request was sent. Tap \"Inspect live destination (opt-in)\" above if you want to trace redirects."
                )
            }
        }
    }

    item(key = "url_tech_details_${scan.id}") {
        ExpandableDetailsSection(
            title = "View analysis details",
            subtitle = "Normalized address, Punycode/IDN, pinned IP, check coverage & evidence",
            expanded = techExpanded,
            onToggle = onToggleTech,
            toggleTestTag = "phishlens_tech_toggle"
        ) {
            KeyValueLine("Display host", scan.displayHost, monospaceValue = true)
            KeyValueLine("ASCII / Punycode host", scan.asciiHost, monospaceValue = true)
            KeyValueLine("Stored redacted URL", scan.rawUrlRedacted, monospaceValue = true)
            KeyValueLine("Source", scan.source.displayName)
            KeyValueLine("Internationalized (IDN)", if (scan.isIdn) "Yes" else "No")
            KeyValueLine("Known shortener", if (scan.isShortener) "Yes" else "No")
            KeyValueLine("Direct IP address", if (scan.isIpLiteral) "Yes" else "No")
            scan.safeFetchSummary?.resolvedIp?.let {
                KeyValueLine("Resolved IP (pinned)", it, monospaceValue = true)
            }
            HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp), color = MaterialTheme.colorScheme.outlineVariant)
            scan.checksRun.forEach { CheckCoverageRow(text = it, executed = true) }
            scan.checksNotRun.forEach { CheckCoverageRow(text = it, executed = false) }
            if (scan.findings.isNotEmpty()) {
                HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp), color = MaterialTheme.colorScheme.outlineVariant)
                Text(
                    text = "Matched rules & evidence (${scan.findings.size})",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(6.dp))
                scan.findings.forEach { f ->
                    val prov = UrlExplainabilityBuilder.resolveProvenance(f)
                    Text(
                        text = "${f.code} · ${f.severity.name} · ${prov.badgeLabel}",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.primary
                    )
                    if (f.evidence.isNotEmpty()) {
                        f.evidence.take(3).forEach { ev ->
                            Text(
                                text = "  ${ev.label}: ${ev.value}",
                                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                }
            }
        }
    }
}

@Composable
private fun UrlExplainabilityCard(scan: UrlScanRecord) {
    val colors = LocalSentinelColors.current
    val summary = remember(scan) { UrlExplainabilityBuilder.build(scan) }

    SentinelCard(modifier = Modifier.testTag("phishlens_explainability_card")) {
        Text(
            text = summary.title,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = summary.summaryStatement,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        if (summary.reasons.isNotEmpty()) {
            Spacer(modifier = Modifier.height(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                summary.reasons.forEachIndexed { idx, reason ->
                    val (provBg, provFg) = when (reason.provenance) {
                        SignalProvenance.LOCAL_INTEL -> colors.criticalBg to colors.criticalFg
                        SignalProvenance.SAFE_FETCH -> colors.infoBg to colors.infoFg
                        SignalProvenance.LOCAL_CHECK -> colors.subtleSurface to MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("phishlens_explain_reason_$idx"),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${idx + 1}. ${reason.headline}",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.weight(1f).padding(end = 8.dp)
                            )
                            StatusPill(
                                text = reason.provenance.badgeLabel,
                                backgroundColor = provBg,
                                contentColor = provFg
                            )
                        }
                        Text(
                            text = reason.plainExplanation,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        summary.policyBlockNotice?.let { notice ->
            Spacer(modifier = Modifier.height(10.dp))
            SentinelCard(
                containerColor = colors.infoBg.copy(alpha = 0.7f),
                borderColor = colors.infoFg.copy(alpha = 0.25f),
                modifier = Modifier.testTag("phishlens_policy_block_notice")
            ) {
                Row(
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Lock,
                        contentDescription = null,
                        tint = colors.infoFg,
                        modifier = Modifier.size(18.dp)
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            text = "Network safety policy block (not a malware verdict)",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = colors.infoFg
                        )
                        Text(
                            text = notice,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                }
            }
        }

        if (summary.checksNotPerformed.isNotEmpty()) {
            Spacer(modifier = Modifier.height(10.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(modifier = Modifier.height(8.dp))
            Column(
                modifier = Modifier.testTag("phishlens_not_checked_list"),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = "Not checked in this run",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                summary.checksNotPerformed.take(4).forEach { notRun ->
                    Text(
                        text = "• $notRun",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

private data class UrlAnatomyParts(
    val scheme: String?,
    val hasCredentials: Boolean,
    val subdomain: String?,
    val baseDomain: String,
    val port: String?,
    val path: String?,
    val querySummary: String?
)

private fun parseUrlAnatomy(scan: UrlScanRecord): UrlAnatomyParts {
    val raw = scan.rawUrlRedacted.ifBlank { scan.normalizedUrl }
    val afterScheme = raw.substringAfter("://", missingDelimiterValue = raw)
    val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
    val hasCredentials = authority.contains('@')
    val hostPort = authority.substringAfterLast('@')
    val port = if (!hostPort.startsWith("[") && hostPort.contains(':')) {
        hostPort.substringAfterLast(':').takeIf { it.all(Char::isDigit) }
    } else null

    val host = scan.displayHost.ifBlank { hostPort.substringBefore(':') }
    val (subdomain, baseDomain) = if (scan.isIpLiteral || !host.contains('.')) {
        null to host.ifBlank { "Unknown" }
    } else {
        val labels = host.split('.').filter { it.isNotBlank() }
        if (labels.size > 2) {
            labels.dropLast(2).joinToString(".") to labels.takeLast(2).joinToString(".")
        } else {
            null to host
        }
    }

    val remainder = if (afterScheme.contains('/')) {
        "/" + afterScheme.substringAfter('/')
    } else {
        ""
    }
    val pathPart = remainder.substringBefore('?').substringBefore('#').takeIf { it.isNotBlank() && it != "/" }
    val queryRaw = raw.substringAfter('?', missingDelimiterValue = "").substringBefore('#')
    val querySummary = if (queryRaw.isNotBlank()) {
        val keyCount = queryRaw.split('&').count { it.isNotBlank() }
        if (keyCount == 1) "1 parameter (redacted)" else "$keyCount parameters (redacted)"
    } else null

    return UrlAnatomyParts(
        scheme = scan.scheme.ifBlank { null },
        hasCredentials = hasCredentials,
        subdomain = subdomain,
        baseDomain = baseDomain,
        port = port,
        path = pathPart,
        querySummary = querySummary
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun UrlStructureDiagramCard(scan: UrlScanRecord) {
    val colors = LocalSentinelColors.current
    val anatomy = remember(scan) { parseUrlAnatomy(scan) }

    SentinelCard(modifier = Modifier.testTag("phishlens_url_structure_card")) {
        Text(
            text = "Link anatomy",
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = "Key parts of this web address broken out so deceptive lookalikes stand out.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(10.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            anatomy.scheme?.let { scheme ->
                val isHttps = scheme.equals("https", ignoreCase = true)
                DiagramTokenBox(
                    partLabel = "Protocol",
                    partValue = scheme.lowercase(),
                    containerColor = if (isHttps) colors.positiveBg else colors.warningBg,
                    valueColor = if (isHttps) colors.positiveFg else colors.warningFg
                )
            }
            if (anatomy.hasCredentials) {
                DiagramTokenBox(
                    partLabel = "Embedded @",
                    partValue = "Hidden userinfo",
                    containerColor = colors.criticalBg,
                    valueColor = colors.criticalFg
                )
            }
            anatomy.subdomain?.let { sub ->
                DiagramTokenBox(
                    partLabel = "Subdomain",
                    partValue = sub,
                    containerColor = colors.subtleSurface,
                    valueColor = MaterialTheme.colorScheme.onSurface
                )
            }
            DiagramTokenBox(
                partLabel = if (scan.isIpLiteral) "Direct IP" else "Domain",
                partValue = anatomy.baseDomain,
                containerColor = if (scan.isIpLiteral) colors.warningBg else colors.infoBg,
                valueColor = if (scan.isIpLiteral) colors.warningFg else colors.infoFg
            )
            anatomy.port?.let { port ->
                val standardPort = port == "80" || port == "443"
                DiagramTokenBox(
                    partLabel = "Port",
                    partValue = ":$port",
                    containerColor = if (standardPort) colors.subtleSurface else colors.warningBg,
                    valueColor = if (standardPort) MaterialTheme.colorScheme.onSurface else colors.warningFg
                )
            }
            anatomy.path?.let { path ->
                DiagramTokenBox(
                    partLabel = "Path",
                    partValue = path,
                    containerColor = colors.subtleSurface,
                    valueColor = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            anatomy.querySummary?.let { q ->
                DiagramTokenBox(
                    partLabel = "Query",
                    partValue = q,
                    containerColor = colors.subtleSurface,
                    valueColor = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun UrlIndicatorsOverviewCard(scan: UrlScanRecord) {
    val colors = LocalSentinelColors.current
    val criticalHigh = scan.findings.count { it.severity == Severity.CRITICAL || it.severity == Severity.HIGH }
    val medium = scan.findings.count { it.severity == Severity.MEDIUM }
    val lowInfo = scan.findings.count { it.severity == Severity.LOW || it.severity == Severity.INFO }

    SentinelCard(modifier = Modifier.testTag("phishlens_indicators_card")) {
        Text(
            text = "Domain & safety traits",
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(8.dp))
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            StatusPill(
                text = if (scan.verdict == Verdict.KNOWN_MALICIOUS) "Local blocklist hit" else "Not on local blocklist",
                backgroundColor = if (scan.verdict == Verdict.KNOWN_MALICIOUS) colors.criticalBg else colors.positiveBg,
                contentColor = if (scan.verdict == Verdict.KNOWN_MALICIOUS) colors.criticalFg else colors.positiveFg
            )
            if (scan.isIdn) {
                StatusPill(
                    text = "Internationalized (IDN)",
                    backgroundColor = colors.warningBg,
                    contentColor = colors.warningFg
                )
            }
            if (scan.isShortener) {
                StatusPill(
                    text = "URL shortener",
                    backgroundColor = colors.warningBg,
                    contentColor = colors.warningFg
                )
            }
            if (scan.isIpLiteral) {
                StatusPill(
                    text = "Direct IP host",
                    backgroundColor = colors.warningBg,
                    contentColor = colors.warningFg
                )
            }
            StatusPill(
                text = if (scan.safeFetchSummary != null) "Live redirect checked" else "Offline check only",
                backgroundColor = colors.infoBg,
                contentColor = colors.infoFg
            )
        }

        Spacer(modifier = Modifier.height(12.dp))
        SegmentedDistributionBar(
            title = "Findings by severity",
            segments = listOf(
                ChartSegment("High / Critical", criticalHigh, colors.criticalFg),
                ChartSegment("Review", medium, colors.warningFg),
                ChartSegment("Low / Info", lowInfo, colors.infoFg)
            ),
            emptyMessage = "No suspicious URL indicators were recorded.",
            barTestTag = "phishlens_severity_chart"
        )
    }
}

@Composable
private fun RedirectChainTimeline(hops: List<RedirectHop>) {
    val colors = LocalSentinelColors.current
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("phishlens_redirect_timeline"),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Text(
            text = "Redirect chain (${hops.size} ${if (hops.size == 1) "step" else "steps"})",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        hops.forEachIndexed { idx, hop ->
            val dotColor = when {
                hop.blockedByPolicy -> colors.criticalFg
                idx == hops.lastIndex -> colors.positiveFg
                else -> MaterialTheme.colorScheme.primary
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Box(
                        modifier = Modifier
                            .size(10.dp)
                            .clip(CircleShape)
                            .background(dotColor)
                    )
                    if (idx < hops.lastIndex) {
                        Box(
                            modifier = Modifier
                                .width(2.dp)
                                .height(28.dp)
                                .background(MaterialTheme.colorScheme.outlineVariant)
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "Step ${idx + 1}",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        hop.statusCode?.let { code ->
                            StatusPill(
                                text = "HTTP $code",
                                backgroundColor = colors.mutedBg,
                                contentColor = colors.mutedFg
                            )
                        }
                        if (hop.blockedByPolicy) {
                            StatusPill(
                                text = "Blocked",
                                backgroundColor = colors.criticalBg,
                                contentColor = colors.criticalFg
                            )
                        }
                    }
                    Text(
                        text = hop.url,
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    hop.resolvedIp?.let { ip ->
                        Text(
                            text = "Resolved IP: $ip",
                            style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    hop.blockReason?.let { reason ->
                        Text(
                            text = reason,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (hop.blockedByPolicy) colors.criticalFg else MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun UrlFindingCard(finding: Finding) {
    val colors = LocalSentinelColors.current
    val (bg, fg) = when (finding.severity) {
        Severity.CRITICAL, Severity.HIGH -> colors.criticalBg to colors.criticalFg
        Severity.MEDIUM -> colors.warningBg to colors.warningFg
        Severity.LOW -> colors.infoBg to colors.infoFg
        Severity.INFO -> colors.mutedBg to colors.mutedFg
    }
    SentinelCard(containerColor = bg.copy(alpha = 0.65f), borderColor = fg.copy(alpha = 0.25f)) {
        Row(
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = Icons.Filled.Warning,
                contentDescription = null,
                tint = fg,
                modifier = Modifier.size(20.dp)
            )
            Column(modifier = Modifier.weight(1f)) {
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
                        text = "What to do: $rec",
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }
    }
}

@Composable
private fun QrInspectorCard(
    qrInput: String,
    cameraNotice: String?,
    onQrInputChange: (String) -> Unit,
    onInspectQr: () -> Unit,
    onRequestCameraScan: () -> Unit,
    onPickQrImage: () -> Unit
) {
    SentinelCard {
        Text(
            text = "Inspect QR content safely",
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "Scan with your camera, pick a QR screenshot from photos, or paste QR text. Sentinel previews payloads safely without running automatic actions.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Button(
                onClick = onRequestCameraScan,
                modifier = Modifier
                    .weight(1f)
                    .testTag("phishlens_qr_camera_button")
            ) {
                Icon(Icons.Filled.CameraAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("Scan QR")
            }
            OutlinedButton(
                onClick = onPickQrImage,
                modifier = Modifier
                    .weight(1f)
                    .testTag("phishlens_qr_image_button")
            ) {
                Icon(Icons.Filled.Image, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text("QR image")
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedTextField(
            value = qrInput,
            onValueChange = onQrInputChange,
            label = { Text("QR code payload text") },
            placeholder = { Text("WIFI:T:WPA;S:CafeGuest;P:secret;; or https://...") },
            maxLines = 4,
            modifier = Modifier
                .fillMaxWidth()
                .testTag("phishlens_qr_input")
        )
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedButton(
            onClick = onInspectQr,
            enabled = qrInput.isNotBlank(),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("phishlens_qr_inspect_button")
        ) {
            Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text("Inspect QR")
        }
        cameraNotice?.let { notice ->
            Spacer(modifier = Modifier.height(10.dp))
            InformationalNotice(text = notice)
        }
    }
}

@Composable
private fun QrInspectionResultCard(
    inspection: QrPayloadInspection,
    onCheckEmbeddedLink: (String) -> Unit
) {
    val colors = LocalSentinelColors.current
    SentinelCard(modifier = Modifier.testTag("phishlens_qr_result")) {
        StatusPill(
            text = inspection.type.displayName,
            backgroundColor = colors.infoBg,
            contentColor = colors.infoFg
        )
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = inspection.summary,
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(8.dp))
        inspection.fields.forEach { (k, v) ->
            KeyValueLine(label = k, value = v)
        }
        Spacer(modifier = Modifier.height(8.dp))
        InformationalNotice(text = inspection.safetyGuidance)
        inspection.embeddedUrl?.let { url ->
            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = { onCheckEmbeddedLink(url) },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("qr_check_embedded_link_button")
            ) {
                Text("Check embedded link offline")
            }
        }
    }
}

@Composable
private fun RecentUrlScanRow(
    scan: UrlScanRecord,
    onSelect: () -> Unit,
    onDelete: () -> Unit
) {
    SentinelCard(onClick = onSelect, modifier = Modifier.testTag("url_scan_card_${scan.id}")) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = scan.displayHost.ifBlank { scan.rawUrlRedacted },
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = scan.rawUrlRedacted,
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(6.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    FriendlyVerdictPill(verdict = scan.verdict)
                    Text(
                        text = SentinelCopy.friendlyDate(scan.scannedAtUtcMs),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            IconButton(
                onClick = onDelete,
                modifier = Modifier.size(48.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.DeleteOutline,
                    contentDescription = "Delete link check",
                    tint = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
