package com.example.sentinel.engine.intel

import com.example.sentinel.engine.model.CorrelationRelation
import com.example.sentinel.engine.model.IndicatorType

data class IndicatorSighting(
    val indicatorId: Long,
    val indicatorType: IndicatorType,
    val indicatorValue: String,
    val subjectKind: String,
    val subjectId: String,
    val observedAtUtcMs: Long,
    val context: String?
)

data class CrossModuleCorrelation(
    val indicatorId: Long,
    val indicatorType: IndicatorType,
    val indicatorValue: String,
    val subjectKinds: List<String>,
    val subjectIds: List<String>,
    val relation: CorrelationRelation,
    val explanation: String,
    val latestObservedAtUtcMs: Long
)

/**
 * Pure-Kotlin non-causal cross-module correlation engine.
 *
 * Groups shared indicators observed across two or more distinct Sentinel modules
 * (e.g., FileSleuth extracted IOC + PhishLens link check + NetWatch DNS policy check).
 * Strictly reports shared indicator observations without claiming causation or attribution.
 */
object CorrelationEngine {

    fun correlate(sightings: List<IndicatorSighting>): List<CrossModuleCorrelation> {
        if (sightings.isEmpty()) return emptyList()

        return sightings
            .groupBy { it.indicatorId }
            .values
            .mapNotNull { group ->
                val distinctKinds = group.map { it.subjectKind }.distinct().sorted()
                if (distinctKinds.size < 2) return@mapNotNull null

                val first = group.first()
                val subjectIds = group.map { it.subjectId }.distinct()
                val latestTs = group.maxOf { it.observedAtUtcMs }
                val moduleNames = distinctKinds.joinToString(" and ") { friendlySubjectKind(it) }

                CrossModuleCorrelation(
                    indicatorId = first.indicatorId,
                    indicatorType = first.indicatorType,
                    indicatorValue = first.indicatorValue,
                    subjectKinds = distinctKinds,
                    subjectIds = subjectIds,
                    relation = CorrelationRelation.SHARES_INDICATOR,
                    explanation = "Shared ${first.indicatorType.name.lowercase()} indicator observed across $moduleNames. Sharing an indicator does not prove one item caused the other.",
                    latestObservedAtUtcMs = latestTs
                )
            }
            .sortedByDescending { it.latestObservedAtUtcMs }
    }

    fun friendlySubjectKind(subjectKind: String): String = when (subjectKind) {
        "FILE_ANALYSIS" -> "File check"
        "URL_SCAN" -> "Link check"
        "DEVICE_AUDIT" -> "Device check"
        "DNS_OBSERVATION" -> "Network policy check"
        else -> subjectKind.lowercase().replace('_', ' ')
    }
}
