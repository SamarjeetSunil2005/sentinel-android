package com.example.sentinel.feature.settings

import android.os.Build
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.R
import com.example.sentinel.core.designsystem.KeyValueLine
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.PageHeader
import com.example.sentinel.core.designsystem.SectionHeading
import com.example.sentinel.core.designsystem.SentinelCard
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.model.ThemePreference

@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel,
    onOpenDiagnostics: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val colors = LocalSentinelColors.current
    val layout = LocalSentinelLayout.current

    // 0 = closed, 1 = first confirmation, 2 = final confirmation
    var wipeDialogStep by remember { mutableIntStateOf(0) }

    if (wipeDialogStep == 1) {
        AlertDialog(
            onDismissRequest = { wipeDialogStep = 0 },
            title = { Text(stringResource(R.string.settings_wipe_step1_title)) },
            text = { Text(stringResource(R.string.settings_wipe_step1_body)) },
            confirmButton = {
                TextButton(
                    onClick = { wipeDialogStep = 2 },
                    modifier = Modifier.testTag("wipe_step1_continue_button")
                ) {
                    Text(
                        text = stringResource(R.string.settings_wipe_step1_continue),
                        color = MaterialTheme.colorScheme.error
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { wipeDialogStep = 0 }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    } else if (wipeDialogStep == 2) {
        AlertDialog(
            onDismissRequest = { wipeDialogStep = 0 },
            title = { Text(stringResource(R.string.settings_wipe_step2_title)) },
            text = { Text(stringResource(R.string.settings_wipe_step2_body)) },
            confirmButton = {
                TextButton(
                    onClick = {
                        wipeDialogStep = 0
                        viewModel.performCompleteWipe()
                    },
                    modifier = Modifier.testTag("confirm_wipe_all_button")
                ) {
                    Text(
                        text = stringResource(R.string.settings_wipe_confirm),
                        color = MaterialTheme.colorScheme.error
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = { wipeDialogStep = 0 }) {
                    Text(stringResource(R.string.action_cancel))
                }
            }
        )
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .testTag("settings_screen"),
        contentPadding = layout.screenPadding,
        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
    ) {
        // Header
        item {
            PageHeader(
                title = stringResource(R.string.settings_title),
                subtitle = stringResource(R.string.settings_subtitle)
            )
        }

        // Wipe / Status Confirmation Banner
        state.statusMessage?.let { msg ->
            item {
                SentinelCard(
                    containerColor = colors.positiveBg,
                    borderColor = colors.positiveFg.copy(alpha = 0.25f),
                    modifier = Modifier.testTag("settings_wipe_banner")
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(
                            text = msg,
                            style = MaterialTheme.typography.bodyMedium,
                            color = colors.positiveFg,
                            modifier = Modifier.weight(1f)
                        )
                        IconButton(
                            onClick = { viewModel.clearStatusMessage() },
                            modifier = Modifier.size(48.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Filled.Close,
                                contentDescription = "Dismiss message",
                                tint = colors.positiveFg
                            )
                        }
                    }
                }
            }
        }

        if (layout.useTwoColumnContent) {
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                ) {
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                    ) {
                        AppearanceSection(
                            selectedPreference = state.settings.themePreference,
                            dynamicColorEnabled = state.settings.dynamicColorEnabled,
                            onSelectTheme = viewModel::setThemePreference,
                            onToggleDynamicColor = viewModel::setDynamicColorEnabled
                        )
                        PrivacySection()
                        StorageSection(
                            importCapMiB = state.settings.importCapMiB,
                            retentionDays = state.settings.quarantineRetentionDays,
                            onSetImportCap = viewModel::setImportCapMiB,
                            onSetRetentionDays = viewModel::setQuarantineRetentionDays
                        )
                    }
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(layout.sectionSpacing)
                    ) {
                        NotificationsSection()
                        AboutSection()
                        DataManagementSection(onRequestWipe = { wipeDialogStep = 1 })
                        DiagnosticsEntrySection(onOpenDiagnostics = onOpenDiagnostics)
                    }
                }
            }
        } else {
            // 1. Appearance
            item {
                AppearanceSection(
                    selectedPreference = state.settings.themePreference,
                    dynamicColorEnabled = state.settings.dynamicColorEnabled,
                    onSelectTheme = viewModel::setThemePreference,
                    onToggleDynamicColor = viewModel::setDynamicColorEnabled
                )
            }

            // 2. Privacy
            item {
                PrivacySection()
            }

            // 3. Storage
            item {
                StorageSection(
                    importCapMiB = state.settings.importCapMiB,
                    retentionDays = state.settings.quarantineRetentionDays,
                    onSetImportCap = viewModel::setImportCapMiB,
                    onSetRetentionDays = viewModel::setQuarantineRetentionDays
                )
            }

            // 4. Diagnostics & Logs
            item {
                DiagnosticsEntrySection(onOpenDiagnostics = onOpenDiagnostics)
            }

            // 5. Notifications
            item {
                NotificationsSection()
            }

            // 6. About
            item {
                AboutSection()
            }

            // 7. Data management (Visually Separated Destructive Section with Two-Step Confirmation)
            item {
                Spacer(modifier = Modifier.height(4.dp))
                DataManagementSection(onRequestWipe = { wipeDialogStep = 1 })
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AppearanceSection(
    selectedPreference: ThemePreference,
    dynamicColorEnabled: Boolean,
    onSelectTheme: (ThemePreference) -> Unit,
    onToggleDynamicColor: (Boolean) -> Unit
) {
    val themeOptions = listOf(
        ThemePreference.LIGHT to "Light",
        ThemePreference.DARK to "Dark",
        ThemePreference.SYSTEM to "System"
    )
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.settings_section_appearance))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            Text(
                text = "Theme",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Choose how SENTINEL looks on this phone.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                themeOptions.forEachIndexed { index, (pref, label) ->
                    SegmentedButton(
                        selected = selectedPreference == pref,
                        onClick = { onSelectTheme(pref) },
                        shape = SegmentedButtonDefaults.itemShape(
                            index = index,
                            count = themeOptions.size
                        ),
                        modifier = Modifier.testTag("theme_chip_${pref.name.lowercase()}")
                    ) {
                        Text(
                            text = label,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 12.dp),
                    color = MaterialTheme.colorScheme.outlineVariant
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 12.dp)
                    ) {
                        Text(
                            text = "Dynamic color (Material You)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Off by default to keep SENTINEL's security palette consistent. Turn on to adapt accents to your wallpaper.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(
                        checked = dynamicColorEnabled,
                        onCheckedChange = onToggleDynamicColor,
                        modifier = Modifier.testTag("settings_dynamic_color_switch")
                    )
                }
            }
        }
    }
}

@Composable
private fun PrivacySection() {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.settings_section_privacy))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Lock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = "Private by default",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            KeyValueLine("On-device processing", "File, device, and offline link checks run locally")
            KeyValueLine("Live link inspection", "Opt-in per link only")
            KeyValueLine("Data-sharing preferences", "Never uploaded automatically")
            KeyValueLine("Android cloud backup", "Disabled")
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun StorageSection(
    importCapMiB: Int,
    retentionDays: Int,
    onSetImportCap: (Int) -> Unit,
    onSetRetentionDays: (Int) -> Unit
) {
    val sizeOptions = listOf(25, 50, 100).filter { it <= ResourceBudget.HARD_IMPORT_CAP_MIB }
    val retentionOptions = listOf(1, 7, 14, 30)
    val retentionLabel = if (retentionDays == 1) "1 day" else "$retentionDays days"

    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.settings_section_storage))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Maximum file size",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .weight(1f)
                        .padding(end = 8.dp)
                )
                Text(
                    text = "$importCapMiB MB",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.testTag("settings_import_cap_value")
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Files larger than this size are skipped to keep your phone responsive.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                sizeOptions.forEachIndexed { index, sizeMb ->
                    SegmentedButton(
                        selected = importCapMiB == sizeMb,
                        onClick = { onSetImportCap(sizeMb) },
                        shape = SegmentedButtonDefaults.itemShape(
                            index = index,
                            count = sizeOptions.size
                        ),
                        modifier = Modifier.testTag("import_cap_chip_$sizeMb")
                    ) {
                        Text(
                            text = "$sizeMb MB",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 12.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "Temporary file retention",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .weight(1f)
                        .padding(end = 8.dp)
                )
                Text(
                    text = retentionLabel,
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.testTag("settings_retention_value")
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Temporary copies used during file checks are kept for this long unless you delete them sooner.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                retentionOptions.forEachIndexed { index, days ->
                    val label = if (days == 1) "1d" else "${days}d"
                    SegmentedButton(
                        selected = retentionDays == days,
                        onClick = { onSetRetentionDays(days) },
                        shape = SegmentedButtonDefaults.itemShape(
                            index = index,
                            count = retentionOptions.size
                        ),
                        modifier = Modifier.testTag("retention_chip_$days")
                    ) {
                        Text(
                            text = label,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 12.dp),
                color = MaterialTheme.colorScheme.outlineVariant
            )

            KeyValueLine("Temporary files", "Stored privately inside SENTINEL")
        }
    }
}

@Composable
private fun DiagnosticsEntrySection(onOpenDiagnostics: () -> Unit) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.settings_section_diagnostics))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard(onClick = onOpenDiagnostics) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Build,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    text = stringResource(R.string.settings_diagnostics_title),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = stringResource(R.string.settings_diagnostics_desc),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedButton(
                onClick = onOpenDiagnostics,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("settings_open_diagnostics_button")
            ) {
                Text(stringResource(R.string.settings_diagnostics_cta))
            }
        }
    }
}

@Composable
private fun NotificationsSection() {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.settings_section_notifications))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            KeyValueLine("Security alerts", "Shown inside the app")
            KeyValueLine("Live VPN alerts", "Waiting for device validation")
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Alerts from file, link, and device checks appear on Home and Activity. Background network notifications require physical-device VPN validation first.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun AboutSection() {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .testTag("settings_about_section")
    ) {
        SectionHeading(title = stringResource(R.string.settings_section_about))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard {
            KeyValueLine("Version", "1.0.0")
            KeyValueLine("Privacy model", "Local-first, offline security checks")
            KeyValueLine("Open-source licenses", "Android Jetpack & Material 3")
        }
    }
}

@Composable
private fun DataManagementSection(onRequestWipe: () -> Unit) {
    Column(modifier = Modifier.fillMaxWidth()) {
        SectionHeading(title = stringResource(R.string.settings_section_data_management))
        Spacer(modifier = Modifier.height(8.dp))
        SentinelCard(
            borderColor = MaterialTheme.colorScheme.error.copy(alpha = 0.35f)
        ) {
            Text(
                text = stringResource(R.string.settings_wipe_cta),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.error
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = "Removes all temporary files, clears your scan history and alerts, and resets saved preferences on this phone. Individual files can also be removed from Scan or Activity.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(modifier = Modifier.height(14.dp))
            OutlinedButton(
                onClick = onRequestWipe,
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("wipe_all_button")
            ) {
                Icon(
                    imageVector = Icons.Filled.DeleteForever,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(stringResource(R.string.settings_wipe_cta))
            }
        }
    }
}
