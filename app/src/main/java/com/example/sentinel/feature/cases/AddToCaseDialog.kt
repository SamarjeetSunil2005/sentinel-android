package com.example.sentinel.feature.cases

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.sentinel.core.designsystem.LocalSentinelColors
import com.example.sentinel.core.designsystem.StatusPill
import com.example.sentinel.engine.cases.CaseEvidenceDraft
import com.example.sentinel.engine.cases.displayLabel
import com.example.sentinel.engine.model.CaseSummary
import com.example.sentinel.engine.model.Severity

/**
 * Reusable dialog to attach an evidence item to an existing investigation case
 * or create a new case (optionally pre-populated with that item).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AddToCaseDialog(
    existingCases: List<CaseSummary>,
    draft: CaseEvidenceDraft?,
    onAttachToExisting: (caseId: String) -> Unit,
    onCreateNewCase: (title: String, severity: Severity, summary: String?) -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalSentinelColors.current
    var creatingNew by remember(existingCases, draft) {
        mutableStateOf(draft == null || existingCases.isEmpty())
    }
    var title by remember(draft) {
        mutableStateOf(
            draft?.let { "${it.itemKind.displayLabel}: ${it.title}".take(80) }.orEmpty()
        )
    }
    var summary by remember(draft) { mutableStateOf("") }
    var severity by remember(draft) { mutableStateOf(draft?.severity ?: Severity.MEDIUM) }

    AlertDialog(
        onDismissRequest = onDismiss,
        modifier = Modifier.testTag("add_to_case_dialog"),
        title = {
            Text(
                text = when {
                    draft == null -> "New investigation case"
                    creatingNew -> "Create case with evidence"
                    else -> "Add to investigation case"
                }
            )
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (draft != null) {
                    Text(
                        text = "${draft.itemKind.displayLabel}: ${draft.title}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                    if (existingCases.isNotEmpty()) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            FilterChip(
                                selected = !creatingNew,
                                onClick = { creatingNew = false },
                                label = { Text("Existing (${existingCases.size})") },
                                modifier = Modifier.testTag("case_dialog_mode_existing")
                            )
                            FilterChip(
                                selected = creatingNew,
                                onClick = { creatingNew = true },
                                label = { Text("New case") },
                                modifier = Modifier.testTag("case_dialog_mode_new")
                            )
                        }
                    }
                }

                if (!creatingNew && draft != null) {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 240.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        items(existingCases, key = { it.id }) { item ->
                            Column(modifier = Modifier.fillMaxWidth()) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 4.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                        Text(
                                            text = item.title,
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                        Text(
                                            text = "${item.status.displayLabel()} · ${item.itemCount} item(s)",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = { onAttachToExisting(item.id) },
                                        modifier = Modifier.testTag("attach_to_case_${item.id}")
                                    ) {
                                        Text("Attach")
                                    }
                                }
                                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                            }
                        }
                    }
                } else {
                    OutlinedTextField(
                        value = title,
                        onValueChange = { title = it.take(120) },
                        label = { Text("Case title") },
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("new_case_title_input")
                    )
                    OutlinedTextField(
                        value = summary,
                        onValueChange = { summary = it.take(500) },
                        label = { Text("Summary (optional)") },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("new_case_summary_input")
                    )
                    Text(
                        text = "Priority",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
                            .forEach { sev ->
                                FilterChip(
                                    selected = severity == sev,
                                    onClick = { severity = sev },
                                    label = { Text(sev.name.lowercase().replaceFirstChar { it.uppercase() }) },
                                    modifier = Modifier.testTag("new_case_severity_${sev.name.lowercase()}")
                                )
                            }
                    }
                    if (draft != null) {
                        StatusPill(
                            text = "Saves an immutable redacted snapshot",
                            backgroundColor = colors.mutedBg,
                            contentColor = colors.mutedFg
                        )
                    }
                }
            }
        },
        confirmButton = {
            if (creatingNew) {
                Button(
                    onClick = {
                        onCreateNewCase(
                            title.trim(),
                            severity,
                            summary.trim().ifBlank { null }
                        )
                    },
                    enabled = title.trim().isNotEmpty(),
                    modifier = Modifier.testTag("create_case_confirm_button")
                ) {
                    Text(if (draft != null) "Create & attach" else "Create case")
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("case_dialog_cancel_button")
            ) {
                Text("Cancel")
            }
        }
    )
}
