package com.example.sentinel.engine.cases

import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.model.Severity

/**
 * Builds and parses immutable, redacted JSON evidence snapshots for `case_items.snapshot_json`.
 *
 * Security invariants:
 * - Never includes raw file bytes, binary payloads, or private quarantine file paths.
 * - Strips userinfo credentials and sensitive query parameters from URLs.
 * - Sanitizes free-text fields via [DiagnosticRedactor.sanitizeText].
 */
object CaseEvidenceSnapshotBuilder {

    private val SENSITIVE_META_KEY_REGEX = Regex(
        "(?i)(password|passwd|secret|token|cookie|auth|api_?key|session|private_?key|stored_?path|raw_?bytes|file_?bytes)"
    )

    private val URL_WITH_USERINFO_REGEX = Regex("(?i)\\b(https?://)([^/@\\s]+)@")
    private val SENSITIVE_QUERY_PARAM_REGEX = Regex(
        "(?i)([?&])(token|access_token|id_token|refresh_token|api_?key|key|secret|auth|password|passwd|pwd|session|session_id|sid|sig|signature|code|cookie|jwt)=([^&#\\s]*)"
    )

    fun buildRedactedSnapshot(draft: CaseEvidenceDraft): CaseEvidenceSnapshot {
        val safeMetadata = linkedMapOf<String, String>()
        draft.metadata.entries
            .sortedBy { it.key }
            .forEach { (rawKey, rawValue) ->
                val key = rawKey.trim().take(64)
                if (key.isEmpty()) return@forEach
                if (SENSITIVE_META_KEY_REGEX.containsMatchIn(key)) return@forEach
                val cleanValue = sanitizeValue(rawValue).take(300)
                if (cleanValue.isNotEmpty()) {
                    safeMetadata[key] = cleanValue
                }
            }

        return CaseEvidenceSnapshot(
            schemaVersion = 1,
            itemKind = draft.itemKind,
            itemId = draft.itemId.trim().take(128),
            title = sanitizeValue(draft.title).ifBlank { draft.itemKind.displayLabel }.take(160),
            verdictLabel = sanitizeValue(draft.verdictLabel).ifBlank { "Recorded" }.take(80),
            severity = draft.severity,
            summaryText = sanitizeValue(draft.summaryText).take(500),
            observedAtUtcMs = draft.observedAtUtcMs,
            metadata = safeMetadata
        )
    }

    fun encodeSnapshotJson(snapshot: CaseEvidenceSnapshot): String {
        val root = linkedMapOf<String, Any?>(
            "schema_version" to snapshot.schemaVersion,
            "item_kind" to snapshot.itemKind.name,
            "item_id" to snapshot.itemId,
            "title" to snapshot.title,
            "verdict_label" to snapshot.verdictLabel,
            "severity" to snapshot.severity.name,
            "summary_text" to snapshot.summaryText,
            "observed_at_utc_ms" to snapshot.observedAtUtcMs,
            "metadata" to snapshot.metadata
        )
        return CanonicalJson.encodeCanonicalObject(root)
    }

    fun decodeSnapshotJson(
        json: String,
        fallbackKind: CaseItemKind,
        fallbackItemId: String,
        fallbackObservedAtUtcMs: Long
    ): CaseEvidenceSnapshot {
        val title = extractJsonString(json, "title")
            ?.takeIf { it.isNotBlank() }
            ?: fallbackKind.displayLabel
        val verdictLabel = extractJsonString(json, "verdict_label")
            ?.takeIf { it.isNotBlank() }
            ?: "Recorded"
        val severityName = extractJsonString(json, "severity")
        val severity = Severity.entries.firstOrNull { it.name == severityName } ?: Severity.INFO
        val summaryText = extractJsonString(json, "summary_text").orEmpty()
        val observedAt = extractJsonLong(json, "observed_at_utc_ms") ?: fallbackObservedAtUtcMs
        val kindName = extractJsonString(json, "item_kind")
        val kind = CaseItemKind.entries.firstOrNull { it.name == kindName } ?: fallbackKind
        val metadata = extractFlatStringMap(json, "metadata")

        return CaseEvidenceSnapshot(
            schemaVersion = 1,
            itemKind = kind,
            itemId = extractJsonString(json, "item_id")?.ifBlank { fallbackItemId } ?: fallbackItemId,
            title = title,
            verdictLabel = verdictLabel,
            severity = severity,
            summaryText = summaryText,
            observedAtUtcMs = observedAt,
            metadata = metadata
        )
    }

    fun sanitizeValue(input: String): String {
        var out = input.trim()
        if (out.isEmpty()) return ""
        out = URL_WITH_USERINFO_REGEX.replace(out) { m -> "${m.groupValues[1]}[redacted]@" }
        out = SENSITIVE_QUERY_PARAM_REGEX.replace(out) { m -> "${m.groupValues[1]}${m.groupValues[2]}=[redacted]" }
        out = DiagnosticRedactor.sanitizeText(out)
        return out
    }

    private fun extractJsonString(json: String, key: String): String? {
        val pattern = "\"$key\":"
        val keyIdx = json.indexOf(pattern)
        if (keyIdx < 0) return null
        var i = keyIdx + pattern.length
        while (i < json.length && json[i].isWhitespace()) i++
        if (i >= json.length || json[i] != '"') return null
        i++ // skip opening quote
        val sb = StringBuilder()
        while (i < json.length) {
            val ch = json[i]
            if (ch == '\\' && i + 1 < json.length) {
                when (val esc = json[i + 1]) {
                    '"' -> { sb.append('"'); i += 2 }
                    '\\' -> { sb.append('\\'); i += 2 }
                    'n' -> { sb.append('\n'); i += 2 }
                    'r' -> { sb.append('\r'); i += 2 }
                    't' -> { sb.append('\t'); i += 2 }
                    'u' -> {
                        if (i + 5 < json.length) {
                            val hex = json.substring(i + 2, i + 6)
                            hex.toIntOrNull(16)?.let { sb.append(it.toChar()) }
                            i += 6
                        } else {
                            i += 2
                        }
                    }
                    else -> { sb.append(esc); i += 2 }
                }
            } else if (ch == '"') {
                return sb.toString()
            } else {
                sb.append(ch)
                i++
            }
        }
        return sb.toString()
    }

    private fun extractJsonLong(json: String, key: String): Long? {
        val pattern = "\"$key\":"
        val keyIdx = json.indexOf(pattern)
        if (keyIdx < 0) return null
        var i = keyIdx + pattern.length
        while (i < json.length && json[i].isWhitespace()) i++
        val start = i
        if (i < json.length && json[i] == '-') i++
        while (i < json.length && json[i].isDigit()) i++
        return if (i > start) json.substring(start, i).toLongOrNull() else null
    }

    private fun extractFlatStringMap(json: String, key: String): Map<String, String> {
        val pattern = "\"$key\":{"
        val startIdx = json.indexOf(pattern)
        if (startIdx < 0) return emptyMap()
        var i = startIdx + pattern.length
        val result = linkedMapOf<String, String>()
        while (i < json.length) {
            while (i < json.length && (json[i].isWhitespace() || json[i] == ',')) i++
            if (i >= json.length || json[i] == '}') break
            if (json[i] != '"') break
            val (k, afterKey) = readQuoted(json, i) ?: break
            i = afterKey
            while (i < json.length && (json[i].isWhitespace() || json[i] == ':')) i++
            if (i >= json.length || json[i] != '"') break
            val (v, afterVal) = readQuoted(json, i) ?: break
            i = afterVal
            result[k] = v
        }
        return result
    }

    private fun readQuoted(json: String, openQuoteIdx: Int): Pair<String, Int>? {
        if (openQuoteIdx >= json.length || json[openQuoteIdx] != '"') return null
        var i = openQuoteIdx + 1
        val sb = StringBuilder()
        while (i < json.length) {
            val ch = json[i]
            if (ch == '\\' && i + 1 < json.length) {
                when (val esc = json[i + 1]) {
                    '"' -> { sb.append('"'); i += 2 }
                    '\\' -> { sb.append('\\'); i += 2 }
                    'n' -> { sb.append('\n'); i += 2 }
                    'r' -> { sb.append('\r'); i += 2 }
                    't' -> { sb.append('\t'); i += 2 }
                    'u' -> {
                        if (i + 5 < json.length) {
                            val hex = json.substring(i + 2, i + 6)
                            hex.toIntOrNull(16)?.let { sb.append(it.toChar()) }
                            i += 6
                        } else {
                            i += 2
                        }
                    }
                    else -> { sb.append(esc); i += 2 }
                }
            } else if (ch == '"') {
                return sb.toString() to (i + 1)
            } else {
                sb.append(ch)
                i++
            }
        }
        return null
    }
}
