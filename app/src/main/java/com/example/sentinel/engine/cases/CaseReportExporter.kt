package com.example.sentinel.engine.cases

import com.example.sentinel.engine.common.CanonicalJson
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Generates redacted, offline-safe investigation case reports in JSON, sanitized Markdown,
 * and strictly XSS-safe static HTML (zero scripts, zero external resources).
 */
object CaseReportExporter {

    private val ISO_UTC = DateTimeFormatter.ISO_INSTANT

    fun export(
        detail: CaseDetailRecord,
        format: CaseExportFormat,
        exportedAtUtcMs: Long,
        appVersion: String = "1.0"
    ): String = when (format) {
        CaseExportFormat.JSON -> exportJson(detail, exportedAtUtcMs, appVersion)
        CaseExportFormat.MARKDOWN -> exportMarkdown(detail, exportedAtUtcMs, appVersion)
        CaseExportFormat.HTML -> exportHtml(detail, exportedAtUtcMs, appVersion)
    }

    fun suggestedFileName(caseId: String, format: CaseExportFormat, exportedAtUtcMs: Long): String {
        val shortId = caseId.replace(Regex("[^A-Za-z0-9_-]"), "").take(12).ifBlank { "case" }
        val stamp = DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss")
            .withZone(ZoneOffset.UTC)
            .format(Instant.ofEpochMilli(exportedAtUtcMs))
        return "sentinel_case_${shortId}_${stamp}.${format.fileExtension}"
    }

    private fun exportJson(
        detail: CaseDetailRecord,
        exportedAtUtcMs: Long,
        appVersion: String
    ): String {
        val s = detail.summary
        val itemsList = detail.items.map { item ->
            linkedMapOf<String, Any?>(
                "item_row_id" to item.id,
                "item_kind" to item.itemKind.name,
                "item_id" to item.itemId,
                "added_at_utc" to formatIso(item.addedAtUtcMs),
                "source_still_exists" to item.sourceStillExists,
                "snapshot" to linkedMapOf<String, Any?>(
                    "title" to CaseEvidenceSnapshotBuilder.sanitizeValue(item.snapshot.title),
                    "verdict_label" to CaseEvidenceSnapshotBuilder.sanitizeValue(item.snapshot.verdictLabel),
                    "severity" to item.snapshot.severity.name,
                    "summary_text" to CaseEvidenceSnapshotBuilder.sanitizeValue(item.snapshot.summaryText),
                    "observed_at_utc" to formatIso(item.snapshot.observedAtUtcMs),
                    "metadata" to item.snapshot.metadata.mapValues { (_, v) ->
                        CaseEvidenceSnapshotBuilder.sanitizeValue(v)
                    }
                )
            )
        }
        val notesList = detail.notes.map { note ->
            linkedMapOf<String, Any?>(
                "note_id" to note.id,
                "created_at_utc" to formatIso(note.createdAtUtcMs),
                "supersedes_note_id" to note.supersedesNoteId,
                "is_superseded" to note.isSuperseded,
                "body" to CaseEvidenceSnapshotBuilder.sanitizeValue(note.body)
            )
        }
        val payload = linkedMapOf<String, Any?>(
            "report_schema_version" to 1,
            "generator" to "SENTINEL",
            "app_version" to appVersion,
            "exported_at_utc" to formatIso(exportedAtUtcMs),
            "disclaimer" to "Local static-inspection case report. Evidence entries reflect immutable redacted snapshots captured when attached; raw file bytes and sensitive query credentials are omitted.",
            "case" to linkedMapOf<String, Any?>(
                "id" to s.id,
                "title" to CaseEvidenceSnapshotBuilder.sanitizeValue(s.title),
                "status" to s.status.name,
                "severity" to s.severity.name,
                "summary" to s.summary?.let { CaseEvidenceSnapshotBuilder.sanitizeValue(it) },
                "created_at_utc" to formatIso(s.createdAtUtcMs),
                "updated_at_utc" to formatIso(s.updatedAtUtcMs),
                "closed_at_utc" to detail.closedAtUtcMs?.let { formatIso(it) },
                "evidence_count" to detail.items.size,
                "note_count" to detail.notes.size
            ),
            "evidence_items" to itemsList,
            "notes" to notesList
        )
        return CanonicalJson.encodeCanonicalObject(payload)
    }

    private fun exportMarkdown(
        detail: CaseDetailRecord,
        exportedAtUtcMs: Long,
        appVersion: String
    ): String = buildString {
        val s = detail.summary
        appendLine("# SENTINEL Investigation Case Report")
        appendLine()
        appendLine("- **Case ID:** `${escapeMarkdownInline(s.id)}`")
        appendLine("- **Title:** ${escapeMarkdownInline(CaseEvidenceSnapshotBuilder.sanitizeValue(s.title))}")
        appendLine("- **Status:** ${s.status.displayLabel()}")
        appendLine("- **Severity:** ${s.severity.name}")
        appendLine("- **Created (UTC):** ${formatIso(s.createdAtUtcMs)}")
        appendLine("- **Last updated (UTC):** ${formatIso(s.updatedAtUtcMs)}")
        detail.closedAtUtcMs?.let { closed ->
            appendLine("- **Closed (UTC):** ${formatIso(closed)}")
        }
        appendLine("- **Exported (UTC):** ${formatIso(exportedAtUtcMs)} (SENTINEL $appVersion)")
        appendLine()
        s.summary?.takeIf { it.isNotBlank() }?.let { summary ->
            appendLine("## Summary")
            appendLine()
            appendLine(escapeMarkdownBlock(CaseEvidenceSnapshotBuilder.sanitizeValue(summary)))
            appendLine()
        }

        appendLine("## Attached Evidence (${detail.items.size})")
        appendLine()
        if (detail.items.isEmpty()) {
            appendLine("_No evidence items attached._")
            appendLine()
        } else {
            detail.items.forEachIndexed { idx, item ->
                val snap = item.snapshot
                val statusTag = if (item.sourceStillExists) "Live record available" else "Snapshot only (original record removed)"
                appendLine("### ${idx + 1}. ${escapeMarkdownInline(CaseEvidenceSnapshotBuilder.sanitizeValue(snap.title))}")
                appendLine("- **Type:** ${item.itemKind.displayLabel}")
                appendLine("- **Reference ID:** `${escapeMarkdownInline(item.itemId)}`")
                appendLine("- **Result:** ${escapeMarkdownInline(CaseEvidenceSnapshotBuilder.sanitizeValue(snap.verdictLabel))} (${snap.severity.name})")
                appendLine("- **Observed (UTC):** ${formatIso(snap.observedAtUtcMs)}")
                appendLine("- **Attached (UTC):** ${formatIso(item.addedAtUtcMs)}")
                appendLine("- **Source record:** $statusTag")
                if (snap.summaryText.isNotBlank()) {
                    appendLine("- **Details:** ${escapeMarkdownInline(CaseEvidenceSnapshotBuilder.sanitizeValue(snap.summaryText))}")
                }
                if (snap.metadata.isNotEmpty()) {
                    snap.metadata.forEach { (k, v) ->
                        appendLine("  - ${escapeMarkdownInline(k)}: `${escapeMarkdownInline(CaseEvidenceSnapshotBuilder.sanitizeValue(v))}`")
                    }
                }
                appendLine()
            }
        }

        appendLine("## Investigator Notes (${detail.notes.size})")
        appendLine()
        if (detail.notes.isEmpty()) {
            appendLine("_No notes recorded._")
            appendLine()
        } else {
            detail.notes.forEach { note ->
                val flags = buildList {
                    if (note.supersedesNoteId != null) add("correction for note #${note.supersedesNoteId}")
                    if (note.isSuperseded) add("superseded")
                }
                val suffix = if (flags.isEmpty()) "" else " _(${flags.joinToString(", ")})_"
                appendLine("- **Note #${note.id}** (${formatIso(note.createdAtUtcMs)})$suffix:")
                appendLine("  ${escapeMarkdownInline(CaseEvidenceSnapshotBuilder.sanitizeValue(note.body))}")
            }
            appendLine()
        }

        appendLine("---")
        appendLine("_Generated locally on-device by SENTINEL. Evidence reflects immutable redacted snapshots captured at attachment time; raw file bytes and credentials are never included._")
    }

    private fun exportHtml(
        detail: CaseDetailRecord,
        exportedAtUtcMs: Long,
        appVersion: String
    ): String = buildString {
        val s = detail.summary
        val safeTitle = escapeHtml(CaseEvidenceSnapshotBuilder.sanitizeValue(s.title))
        appendLine("<!DOCTYPE html>")
        appendLine("<html lang=\"en\">")
        appendLine("<head>")
        appendLine("<meta charset=\"utf-8\">")
        appendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
        appendLine("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline';\">")
        appendLine("<title>SENTINEL Case Report - $safeTitle</title>")
        appendLine("<style>")
        appendLine("body{font-family:system-ui,-apple-system,sans-serif;max-width:860px;margin:24px auto;padding:0 16px;color:#1b1f23;line-height:1.5;background:#fafbfc;}")
        appendLine("h1,h2,h3{color:#0f172a;} .meta{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:16px;margin-bottom:16px;}")
        appendLine(".card{background:#fff;border:1px solid #d0d7de;border-radius:10px;padding:14px 16px;margin-bottom:12px;}")
        appendLine(".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;background:#e2e8f0;color:#1e293b;margin-right:6px;}")
        appendLine(".muted{color:#57606a;font-size:13px;} code{background:#f1f5f9;padding:1px 5px;border-radius:4px;font-size:12px;word-break:break-all;}")
        appendLine(".superseded{opacity:0.65;text-decoration:line-through;}")
        appendLine("table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px;} td{padding:4px 8px;border-top:1px solid #e2e8f0;vertical-align:top;}")
        appendLine("</style>")
        appendLine("</head>")
        appendLine("<body>")
        appendLine("<h1>SENTINEL Investigation Case Report</h1>")
        appendLine("<div class=\"meta\">")
        appendLine("<p><strong>Title:</strong> $safeTitle</p>")
        appendLine("<p><span class=\"badge\">${escapeHtml(s.status.displayLabel())}</span><span class=\"badge\">${escapeHtml(s.severity.name)}</span></p>")
        appendLine("<p class=\"muted\">Case ID: <code>${escapeHtml(s.id)}</code> &middot; Created: ${escapeHtml(formatIso(s.createdAtUtcMs))} &middot; Updated: ${escapeHtml(formatIso(s.updatedAtUtcMs))}</p>")
        detail.closedAtUtcMs?.let { closed ->
            appendLine("<p class=\"muted\">Closed: ${escapeHtml(formatIso(closed))}</p>")
        }
        s.summary?.takeIf { it.isNotBlank() }?.let { summary ->
            appendLine("<p>${escapeHtml(CaseEvidenceSnapshotBuilder.sanitizeValue(summary)).replace("\n", "<br>")}</p>")
        }
        appendLine("</div>")

        appendLine("<h2>Attached Evidence (${detail.items.size})</h2>")
        if (detail.items.isEmpty()) {
            appendLine("<p class=\"muted\">No evidence items attached.</p>")
        } else {
            detail.items.forEach { item ->
                val snap = item.snapshot
                appendLine("<div class=\"card\">")
                appendLine("<h3>${escapeHtml(CaseEvidenceSnapshotBuilder.sanitizeValue(snap.title))}</h3>")
                appendLine("<p><span class=\"badge\">${escapeHtml(item.itemKind.displayLabel)}</span><span class=\"badge\">${escapeHtml(CaseEvidenceSnapshotBuilder.sanitizeValue(snap.verdictLabel))}</span><span class=\"badge\">${escapeHtml(snap.severity.name)}</span></p>")
                val sourceLabel = if (item.sourceStillExists) "Live record available" else "Snapshot only (original record removed)"
                appendLine("<p class=\"muted\">Ref: <code>${escapeHtml(item.itemId)}</code> &middot; Observed: ${escapeHtml(formatIso(snap.observedAtUtcMs))} &middot; $sourceLabel</p>")
                if (snap.summaryText.isNotBlank()) {
                    appendLine("<p>${escapeHtml(CaseEvidenceSnapshotBuilder.sanitizeValue(snap.summaryText))}</p>")
                }
                if (snap.metadata.isNotEmpty()) {
                    appendLine("<table>")
                    snap.metadata.forEach { (k, v) ->
                        appendLine("<tr><td><strong>${escapeHtml(k)}</strong></td><td><code>${escapeHtml(CaseEvidenceSnapshotBuilder.sanitizeValue(v))}</code></td></tr>")
                    }
                    appendLine("</table>")
                }
                appendLine("</div>")
            }
        }

        appendLine("<h2>Investigator Notes (${detail.notes.size})</h2>")
        if (detail.notes.isEmpty()) {
            appendLine("<p class=\"muted\">No notes recorded.</p>")
        } else {
            detail.notes.forEach { note ->
                val bodyClass = if (note.isSuperseded) " class=\"superseded\"" else ""
                appendLine("<div class=\"card\">")
                appendLine("<p class=\"muted\">Note #${note.id} &middot; ${escapeHtml(formatIso(note.createdAtUtcMs))}" +
                    (note.supersedesNoteId?.let { " &middot; Correction for Note #$it" }.orEmpty()) +
                    (if (note.isSuperseded) " &middot; Superseded" else "") +
                    "</p>")
                appendLine("<p$bodyClass>${escapeHtml(CaseEvidenceSnapshotBuilder.sanitizeValue(note.body)).replace("\n", "<br>")}</p>")
                appendLine("</div>")
            }
        }

        appendLine("<p class=\"muted\">Exported locally by SENTINEL ${escapeHtml(appVersion)} on ${escapeHtml(formatIso(exportedAtUtcMs))}. Evidence reflects immutable redacted snapshots; raw file bytes and credentials are omitted.</p>")
        appendLine("</body>")
        appendLine("</html>")
    }

    fun escapeHtml(input: String): String = buildString(input.length) {
        for (ch in input) {
            when (ch) {
                '&' -> append("&amp;")
                '<' -> append("&lt;")
                '>' -> append("&gt;")
                '"' -> append("&quot;")
                '\'' -> append("&#39;")
                else -> append(ch)
            }
        }
    }

    private fun escapeMarkdownInline(input: String): String = input
        .replace("\\", "\\\\")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("`", "\\`")
        .replace("\r\n", " ")
        .replace("\n", " ")

    private fun escapeMarkdownBlock(input: String): String = input
        .replace("<", "&lt;")
        .replace(">", "&gt;")

    private fun formatIso(utcMs: Long): String = ISO_UTC.format(Instant.ofEpochMilli(utcMs))
}
