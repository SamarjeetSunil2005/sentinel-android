package com.example.sentinel.engine.model

data class EvidenceLocation(
    val entry: String? = null,
    val byteOffset: Long? = null,
    val length: Long? = null,
    val section: String? = null
)

data class EvidenceRef(
    val kind: String,
    val id: String,
    val role: String = "PRIMARY"
)

data class Evidence(
    val evidenceClass: EvidenceClass,
    val label: String,
    val value: String?,
    val location: EvidenceLocation? = null,
    val ref: EvidenceRef? = null
)

data class FindingDraft(
    val code: String,
    val category: FindingCategory,
    val evidenceClass: EvidenceClass,
    val title: String,
    val explanation: String,
    val severity: Severity,
    val confidence: Confidence,
    val params: Map<String, String> = emptyMap(),
    val evidence: List<Evidence> = emptyList(),
    val ruleId: String? = null
)

data class Finding(
    val id: String,
    val code: String,
    val catalogVersion: Int,
    val module: SourceModule,
    val subjectKind: String,
    val subjectId: String,
    val category: FindingCategory,
    val evidenceClass: EvidenceClass,
    val title: String,
    val explanation: String,
    val severity: Severity,
    val confidence: Confidence,
    val params: Map<String, String>,
    val evidence: List<Evidence>,
    val ruleId: String?,
    val engineVersion: String,
    val createdAtUtcMs: Long
)

data class Indicator(
    val id: Long = 0L,
    val type: IndicatorType,
    val valueNorm: String,
    val firstSeenUtcMs: Long,
    val lastSeenUtcMs: Long,
    val aggReputation: String = "UNKNOWN",
    val aggConfidence: Int = 0
)

data class Provenance(
    val tool: String = "sentinel",
    val appVersion: String,
    val engineVersion: String,
    val isolationMode: IsolationMode? = null,
    val rulesetVersion: String = "none"
)

data class SecurityEvent(
    val id: String,
    val type: String,
    val sourceModule: SourceModule,
    val occurredAtUtcMs: Long,
    val lastOccurredAtUtcMs: Long,
    val recordedAtUtcMs: Long,
    val occurrenceCount: Int,
    val severity: Severity,
    val confidence: Confidence,
    val summary: String,
    val entityKind: String,
    val entityRef: String,
    val mode: EventMode,
    val alertState: AlertState,
    val dedupeKey: String?
)

data class CapabilityStatus(
    val id: String,
    val title: String,
    val module: SourceModule,
    val state: CapabilityState,
    val detail: String
)

data class ParseIssue(
    val stage: String,
    val code: String,
    val message: String,
    val offset: Long? = null
)

data class CaseSummary(
    val id: String,
    val title: String,
    val status: CaseStatus,
    val severity: Severity,
    val summary: String?,
    val itemCount: Int,
    val createdAtUtcMs: Long,
    val updatedAtUtcMs: Long
)

object SentinelEngineInfo {
    const val ENGINE_VERSION = "1.0.0-p1"
    const val CATALOG_VERSION = 2
}
