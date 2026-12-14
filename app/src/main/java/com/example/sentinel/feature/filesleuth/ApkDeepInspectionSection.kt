package com.example.sentinel.feature.filesleuth

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.sentinel.core.designsystem.AdaptiveCardHeader
import com.example.sentinel.core.designsystem.ExpandableDetailsSection
import com.example.sentinel.core.designsystem.InformationalNotice
import com.example.sentinel.core.designsystem.JetBrainsMonoFontFamily
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.MonospaceHashWell
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.engine.file.ApkDeepAnalysisReport
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus

/**
 * Progressive-disclosure UI section for Isolated Deep APK Inspection.
 *
 * Overview shows concise package metadata, signature status + integrity caveat, and counts.
 * Full permissions, exported components, DEX headers, native ABIs, and signer digests
 * open only when the user explicitly expands details.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ApkDeepInspectionSection(
    record: FileAnalysisRecord,
    isRunning: Boolean,
    errorMessage: String?,
    onRunDeepInspection: () -> Unit,
    onCopy: (String, String) -> Unit,
    modifier: Modifier = Modifier
) {
    val layered = record.effectiveLayeredClassification()
    val deepReport = record.apkDeepReport
    val isApkEligible = deepReport != null ||
        layered.packageFormat == PackageFormat.APK_CANDIDATE ||
        layered.packageFormat == PackageFormat.APK_STRUCTURE_VERIFIED ||
        layered.containerFormat == FileType.ZIP
    if (!isApkEligible) return

    val colors = LocalSentinelColors.current
    var detailsExpanded by remember(record.id) { mutableStateOf(false) }
    var showAllPermissions by remember(record.id) { mutableStateOf(false) }
    var showAllComponents by remember(record.id) { mutableStateOf(false) }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag("apk_deep_section"),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        if (deepReport == null) {
            SentinelCard(modifier = Modifier.testTag("apk_deep_cta_card")) {
                AdaptiveCardHeader(
                    icon = Icons.Filled.Android,
                    title = "Deep APK inspection",
                    iconContainerColor = MaterialTheme.colorScheme.primaryContainer,
                    iconTint = MaterialTheme.colorScheme.primary,
                    trailingBadge = {
                        StatusPill(
                            text = "Isolated process",
                            backgroundColor = colors.infoBg,
                            contentColor = colors.infoFg
                        )
                    }
                )
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Inspect AndroidManifest.xml, requested permissions, exported components, DEX headers, native ABIs, and cryptographic APK signatures inside a sandboxed isolated process without installing or running the file.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (!errorMessage.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    SentinelCard(
                        containerColor = colors.warningBg,
                        borderColor = colors.warningFg.copy(alpha = 0.25f),
                        modifier = Modifier.testTag("apk_deep_error_card")
                    ) {
                        Text(
                            text = errorMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.warningFg
                        )
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
                Button(
                    onClick = onRunDeepInspection,
                    enabled = !isRunning && !record.sample.storedPath.isNullOrBlank(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("apk_deep_run_button")
                ) {
                    if (isRunning) {
                        CircularProgressIndicator(
                            modifier = Modifier
                                .size(16.dp)
                                .testTag("apk_deep_progress"),
                            strokeWidth = 2.dp
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Inspecting APK in isolated process…")
                    } else {
                        Icon(Icons.Filled.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Run deep APK inspection")
                    }
                }
                if (record.sample.storedPath.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Temporary quarantined file was deleted. Re-import the file to run deep APK inspection.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            return
        }

        // Concise Deep APK Overview Card
        ApkDeepOverviewCard(
            report = deepReport,
            isRunning = isRunning,
            hasStoredFile = !record.sample.storedPath.isNullOrBlank(),
            onReRun = onRunDeepInspection
        )

        if (!errorMessage.isNullOrBlank()) {
            SentinelCard(
                containerColor = colors.warningBg,
                borderColor = colors.warningFg.copy(alpha = 0.25f),
                modifier = Modifier.testTag("apk_deep_error_card")
            ) {
                Text(
                    text = errorMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.warningFg
                )
            }
        }

        // Progressive Disclosure: Full Technical APK Details
        val permCount = deepReport.manifest?.requestedPermissions?.size ?: 0
        val compCount = deepReport.manifest?.components?.size ?: 0
        ExpandableDetailsSection(
            title = "APK deep inspection details",
            subtitle = "$permCount permissions · $compCount components · ${deepReport.dexFiles.size} DEX · ${deepReport.nativeAbis.size} ABIs",
            expanded = detailsExpanded,
            onToggle = { detailsExpanded = !detailsExpanded },
            toggleTestTag = "apk_deep_details_toggle"
        ) {
            deepReport.manifest?.let { manifest ->
                Text(
                    text = "Manifest flags",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                KeyValueLine("Debuggable", if (manifest.debuggable) "Yes (review recommended)" else "No")
                KeyValueLine("Test-only build", if (manifest.testOnly) "Yes" else "No")
                manifest.allowBackup?.let { KeyValueLine("Allow backup", if (it) "Yes" else "No") }
                manifest.usesCleartextTraffic?.let { KeyValueLine("Cleartext HTTP", if (it) "Allowed" else "Disabled") }
                manifest.sharedUserId?.let { KeyValueLine("Shared user ID", it, monospaceValue = true) }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = "Requested permissions (${manifest.requestedPermissions.size})",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                if (manifest.requestedPermissions.isEmpty()) {
                    Text(
                        text = "No permissions declared in AndroidManifest.xml.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    val visiblePerms = if (showAllPermissions) manifest.requestedPermissions else manifest.requestedPermissions.take(8)
                    visiblePerms.forEach { perm ->
                        Text(
                            text = "• $perm",
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = MaterialTheme.colorScheme.onSurface
                        )
                    }
                    if (manifest.requestedPermissions.size > 8 && !showAllPermissions) {
                        TextButton(onClick = { showAllPermissions = true }) {
                            Text("Show all ${manifest.requestedPermissions.size} permissions")
                        }
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = "Declared components (${manifest.components.size}, ${manifest.exportedComponents.size} exported)",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                if (manifest.components.isEmpty()) {
                    Text(
                        text = "No components declared.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                } else {
                    val sorted = remember(manifest.components) {
                        manifest.components.sortedByDescending { it.isUnprotectedExported || it.exported }
                    }
                    val visibleComps = if (showAllComponents) sorted else sorted.take(8)
                    visibleComps.forEach { comp ->
                        val guardText = when {
                            !comp.exported -> "not exported"
                            !comp.permission.isNullOrBlank() -> "exported · permission-guarded"
                            else -> "exported · no permission guard"
                        }
                        Text(
                            text = "• [${comp.kind.name.lowercase()}] ${comp.name} ($guardText)",
                            style = MaterialTheme.typography.bodySmall.copy(fontFamily = JetBrainsMonoFontFamily),
                            color = if (comp.isUnprotectedExported) colors.warningFg else MaterialTheme.colorScheme.onSurface
                        )
                    }
                    if (sorted.size > 8 && !showAllComponents) {
                        TextButton(onClick = { showAllComponents = true }) {
                            Text("Show all ${sorted.size} components")
                        }
                    }
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(modifier = Modifier.height(8.dp))

            Text(
                text = "DEX bytecode & native libraries",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(4.dp))
            if (deepReport.dexFiles.isEmpty()) {
                Text(
                    text = "No root classes*.dex entries found.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            } else {
                deepReport.dexFiles.forEach { dex ->
                    val statusLabel = if (dex.validMagic) "DEX ${dex.version ?: "?"}" else "Invalid header"
                    KeyValueLine(
                        label = dex.entryName,
                        value = "$statusLabel · ${dex.uncompressedSizeBytes} bytes",
                        monospaceValue = true
                    )
                }
            }
            KeyValueLine(
                label = "Native ABIs",
                value = if (deepReport.nativeAbis.isEmpty()) {
                    "None"
                } else {
                    "${deepReport.nativeAbis.joinToString(", ")} (${deepReport.nativeLibraryCount} .so file(s))"
                }
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Spacer(modifier = Modifier.height(8.dp))

            Text(
                text = "Cryptographic signature (apksig)",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(4.dp))
            val sig = deepReport.signatureSummary
            KeyValueLine(
                label = "Verified schemes",
                value = if (sig.verifiedSchemes.isEmpty()) "None" else sig.verifiedSchemes.joinToString(", ")
            )
            sig.signerSubjects.forEachIndexed { idx, subj ->
                KeyValueLine("Signer ${idx + 1}", subj)
            }
            sig.signerSha256Digests.forEachIndexed { idx, digest ->
                MonospaceHashWell(
                    label = "Signer ${idx + 1} SHA-256",
                    value = digest,
                    onCopy = { onCopy("Signer SHA-256", digest) },
                    copyTag = "apk_signer_sha256_copy_${idx + 1}"
                )
                Spacer(modifier = Modifier.height(6.dp))
            }
            sig.errors.forEach { err ->
                Text(
                    text = "Error: $err",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.criticalFg
                )
            }
            InformationalNotice(
                text = sig.caveatNote,
                icon = Icons.Filled.Info
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ApkDeepOverviewCard(
    report: ApkDeepAnalysisReport,
    isRunning: Boolean,
    hasStoredFile: Boolean,
    onReRun: () -> Unit
) {
    val colors = LocalSentinelColors.current
    val (sigLabel, sigBg, sigFg) = when (report.signatureSummary.status) {
        SignatureStatus.VERIFIED -> Triple(
            "Signed (${report.signatureSummary.verifiedSchemes.joinToString("/").ifBlank { "verified" }})",
            colors.positiveBg,
            colors.positiveFg
        )
        SignatureStatus.INVALID -> Triple("Invalid signature", colors.criticalBg, colors.criticalFg)
        SignatureStatus.UNSIGNED_OR_UNKNOWN -> Triple("Unsigned / unknown", colors.warningBg, colors.warningFg)
        SignatureStatus.NOT_CHECKED -> Triple("Signature not checked", colors.mutedBg, colors.mutedFg)
    }

    SentinelCard(modifier = Modifier.testTag("apk_deep_overview_card")) {
        AdaptiveCardHeader(
            icon = Icons.Filled.VerifiedUser,
            title = "APK inspection overview",
            iconContainerColor = MaterialTheme.colorScheme.primaryContainer,
            iconTint = MaterialTheme.colorScheme.primary,
            trailingBadge = {
                StatusPill(text = sigLabel, backgroundColor = sigBg, contentColor = sigFg)
            }
        )
        Spacer(modifier = Modifier.height(8.dp))

        report.manifest?.let { m ->
            KeyValueLine("Package name", m.packageName ?: "Unknown", monospaceValue = true)
            val versionDisplay = buildString {
                append(m.versionName ?: "—")
                m.versionCode?.let { append(" (code $it)") }
            }
            KeyValueLine("Version", versionDisplay)
            val sdkDisplay = "Min ${m.minSdkVersion ?: "—"} · Target ${m.targetSdkVersion ?: "—"}"
            KeyValueLine("Android SDK", sdkDisplay)
        } ?: run {
            KeyValueLine("Manifest", report.errorMessage ?: "Not parsed")
        }

        Spacer(modifier = Modifier.height(8.dp))
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            StatusPill(
                text = "${report.dexFiles.size} DEX",
                backgroundColor = MaterialTheme.colorScheme.surfaceVariant,
                contentColor = MaterialTheme.colorScheme.onSurface
            )
            StatusPill(
                text = if (report.nativeAbis.isEmpty()) "No native libs" else "${report.nativeAbis.size} ABIs",
                backgroundColor = MaterialTheme.colorScheme.surfaceVariant,
                contentColor = MaterialTheme.colorScheme.onSurface
            )
            report.manifest?.let { m ->
                StatusPill(
                    text = "${m.requestedPermissions.size} permissions",
                    backgroundColor = MaterialTheme.colorScheme.surfaceVariant,
                    contentColor = MaterialTheme.colorScheme.onSurface
                )
                StatusPill(
                    text = "${m.exportedComponents.size} exported",
                    backgroundColor = if (m.unprotectedExportedComponents.isNotEmpty()) colors.warningBg else MaterialTheme.colorScheme.surfaceVariant,
                    contentColor = if (m.unprotectedExportedComponents.isNotEmpty()) colors.warningFg else MaterialTheme.colorScheme.onSurface
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = report.signatureSummary.caveatNote,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )

        if (hasStoredFile) {
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedButton(
                onClick = onReRun,
                enabled = !isRunning,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("apk_deep_rerun_button")
            ) {
                Text(if (isRunning) "Re-running isolated inspection…" else "Re-run isolated APK inspection")
            }
        }
    }
}
