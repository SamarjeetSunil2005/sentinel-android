package com.example.sentinel.engine.cases

import com.example.sentinel.engine.model.CaseStatus
import com.example.sentinel.engine.model.CaseSummary
import com.example.sentinel.engine.model.Severity

/**
 * Pure-Kotlin domain models for SENTINEL Investigation Case Management (F2).
 */
enum class CaseItemKind(val displayLabel: String) {
    FILE_ANALYSIS("File check"),
    URL_SCAN("Link check"),
    DEVICE_AUDIT("Device audit"),
    DNS_OBSERVATION("Network observation"),
    SECURITY_EVENT("Security event")
}

enum class CaseExportFormat(
    val displayLabel: String,
    val fileExtension: String,
    val mimeType: String
) {
    JSON("JSON", "json", "application/json"),
    MARKDOWN("Markdown", "md", "text/markdown"),
    HTML("Static HTML", "html", "text/html")
}

data class CaseEvidenceDraft(
    val itemKind: CaseItemKind,
    val itemId: String,
    val title: String,
    val verdictLabel: String,
    val severity: Severity,
    val summaryText: String,
    val observedAtUtcMs: Long,
    val metadata: Map<String, String> = emptyMap()
)

data class CaseEvidenceSnapshot(
    val schemaVersion: Int = 1,
    val itemKind: CaseItemKind,
    val itemId: String,
    val title: String,
    val verdictLabel: String,
    val severity: Severity,
    val summaryText: String,
    val observedAtUtcMs: Long,
    val metadata: Map<String, String> = emptyMap()
)

data class CaseItemRecord(
    val id: Long,
    val caseId: String,
    val itemKind: CaseItemKind,
    val itemId: String,
    val addedAtUtcMs: Long,
    val snapshotJson: String,
    val snapshot: CaseEvidenceSnapshot,
    val sourceStillExists: Boolean
)

data class CaseNoteRecord(
    val id: Long,
    val caseId: String,
    val body: String,
    val createdAtUtcMs: Long,
    val supersedesNoteId: Long? = null,
    val isSuperseded: Boolean = false
)

data class CaseDetailRecord(
    val summary: CaseSummary,
    val closedAtUtcMs: Long? = null,
    val items: List<CaseItemRecord> = emptyList(),
    val notes: List<CaseNoteRecord> = emptyList()
) {
    val activeNotes: List<CaseNoteRecord>
        get() = notes.filterNot { it.isSuperseded }
}

sealed interface CaseAttachmentResult {
    data class Attached(
        val caseId: String,
        val itemRowId: Long
    ) : CaseAttachmentResult

    data class AlreadyAttached(
        val caseId: String
    ) : CaseAttachmentResult
}

data class CaseExportResult(
    val caseId: String,
    val format: CaseExportFormat,
    val fileName: String,
    val shareUriString: String?,
    val content: String
)

fun CaseStatus.displayLabel(): String = when (this) {
    CaseStatus.OPEN -> "Open"
    CaseStatus.IN_PROGRESS -> "In progress"
    CaseStatus.CLOSED -> "Closed"
    CaseStatus.ARCHIVED -> "Archived"
}
