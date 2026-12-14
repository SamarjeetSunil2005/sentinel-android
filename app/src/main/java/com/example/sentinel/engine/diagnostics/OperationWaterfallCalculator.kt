package com.example.sentinel.engine.diagnostics

import kotlin.math.ceil

data class WaterfallStageBar(
    val stepId: String,
    val sequenceNo: Int,
    val stageCode: String,
    val stageLabel: String,
    val status: StepStatus,
    val startOffsetMs: Long,
    val durationMs: Long?,
    val startFraction: Float,
    val widthFraction: Float,
    val isTimed: Boolean,
    val durationLabel: String,
    val detailHint: String?
)

data class OperationWaterfallModel(
    val operationId: String,
    val totalSpanMs: Long,
    val hasAnyTimedStage: Boolean,
    val stages: List<WaterfallStageBar>,
    val overlapsDetected: Boolean
)

data class StageTimingStat(
    val operationType: OperationType,
    val stageCode: String,
    val stageLabel: String,
    val sampleCount: Int,
    val medianMs: Long,
    val p95Ms: Long
)

data class SlowestStagesSummary(
    val windowLabel: String,
    val operationCountSampled: Int,
    val minSamplesRequired: Int,
    val stats: List<StageTimingStat>
) {
    val hasEnoughSamples: Boolean
        get() = stats.isNotEmpty()
}

/**
 * Pure-Kotlin calculator for Diagnostics operation execution waterfalls and slowest stages (V4).
 *
 * Guarantees:
 * - Strictly distinguishes missing/null duration (`Not timed`) from measured `0 ms`.
 * - Preserves relative start offsets so overlapping/parallel stages remain visible.
 * - Groups slowest stage statistics strictly by `(OperationType, stageCode)` and requires
 *   a minimum sample count before reporting median / p95.
 */
object OperationWaterfallCalculator {

    const val DEFAULT_MIN_SAMPLES = 3
    const val DEFAULT_MAX_SLOW_STAGES = 6

    fun buildWaterfall(
        run: OperationRun,
        steps: List<OperationStep>
    ): OperationWaterfallModel {
        if (steps.isEmpty()) {
            return OperationWaterfallModel(
                operationId = run.id,
                totalSpanMs = (run.durationMs ?: 0L).coerceAtLeast(0L),
                hasAnyTimedStage = false,
                stages = emptyList(),
                overlapsDetected = false
            )
        }

        val ordered = steps.sortedWith(compareBy<OperationStep> { it.sequenceNo }.thenBy { it.startedAtUtcMs })
        val earliestStepStart = ordered.minOf { it.startedAtUtcMs }
        val baseStartUtcMs = minOf(run.startedAtUtcMs, earliestStepStart)

        var maxEndOffsetMs = (run.durationMs ?: 0L).coerceAtLeast(0L)
        var hasAnyTimed = false
        for (step in ordered) {
            val startOffset = (step.startedAtUtcMs - baseStartUtcMs).coerceAtLeast(0L)
            val dur = step.durationMs
            if (dur != null) {
                hasAnyTimed = true
                val endOffset = startOffset + dur.coerceAtLeast(0L)
                if (endOffset > maxEndOffsetMs) {
                    maxEndOffsetMs = endOffset
                }
            } else if (startOffset > maxEndOffsetMs) {
                maxEndOffsetMs = startOffset
            }
        }

        // Detect overlapping/parallel timed intervals
        var overlapsDetected = false
        val timedIntervals = ordered.mapNotNull { step ->
            val dur = step.durationMs ?: return@mapNotNull null
            if (dur <= 0L) return@mapNotNull null
            val s = (step.startedAtUtcMs - baseStartUtcMs).coerceAtLeast(0L)
            s to (s + dur)
        }.sortedBy { it.first }
        for (i in 1 until timedIntervals.size) {
            if (timedIntervals[i].first < timedIntervals[i - 1].second) {
                overlapsDetected = true
                break
            }
        }

        val scaleDenom = maxEndOffsetMs.coerceAtLeast(1L).toFloat()
        val bars = ordered.map { step ->
            val startOffset = (step.startedAtUtcMs - baseStartUtcMs).coerceAtLeast(0L)
            val dur = step.durationMs?.coerceAtLeast(0L)
            val isTimed = dur != null
            val startFrac = if (maxEndOffsetMs > 0L) {
                (startOffset.toFloat() / scaleDenom).coerceIn(0f, 1f)
            } else {
                0f
            }
            val widthFrac = if (isTimed && maxEndOffsetMs > 0L) {
                (dur!!.toFloat() / scaleDenom).coerceIn(0f, (1f - startFrac).coerceAtLeast(0f))
            } else {
                0f
            }
            val durationLabel = when {
                dur != null -> "$dur ms"
                step.status == StepStatus.STARTED -> "Running"
                else -> "Not timed"
            }
            val hint = when {
                step.errorCode != null -> step.errorCode
                step.skipReasonCode != null -> step.skipReasonCode
                step.limitCode != null -> "Limit: ${step.limitCode}"
                else -> null
            }
            WaterfallStageBar(
                stepId = step.id,
                sequenceNo = step.sequenceNo,
                stageCode = step.stageCode,
                stageLabel = step.stageLabel,
                status = step.status,
                startOffsetMs = startOffset,
                durationMs = dur,
                startFraction = startFrac,
                widthFraction = widthFrac,
                isTimed = isTimed,
                durationLabel = durationLabel,
                detailHint = hint
            )
        }

        return OperationWaterfallModel(
            operationId = run.id,
            totalSpanMs = maxEndOffsetMs,
            hasAnyTimedStage = hasAnyTimed,
            stages = bars,
            overlapsDetected = overlapsDetected
        )
    }

    fun computeSlowestStages(
        operations: List<OperationDetail>,
        windowLabel: String = "Last 30 days",
        minSamplesPerStage: Int = DEFAULT_MIN_SAMPLES,
        maxRows: Int = DEFAULT_MAX_SLOW_STAGES
    ): SlowestStagesSummary {
        val grouped = LinkedHashMap<Pair<OperationType, String>, Pair<String, MutableList<Long>>>()

        for (detail in operations) {
            val opType = detail.run.operationType
            for (step in detail.steps) {
                val dur = step.durationMs ?: continue
                if (step.status == StepStatus.SKIPPED || step.status == StepStatus.STARTED) continue
                val key = opType to step.stageCode
                val entry = grouped.getOrPut(key) { step.stageLabel to mutableListOf() }
                entry.second.add(dur.coerceAtLeast(0L))
            }
        }

        val stats = grouped.mapNotNull { (key, pair) ->
            val (label, rawDurations) = pair
            if (rawDurations.size < minSamplesPerStage) return@mapNotNull null
            val sorted = rawDurations.sorted()
            StageTimingStat(
                operationType = key.first,
                stageCode = key.second,
                stageLabel = label,
                sampleCount = sorted.size,
                medianMs = percentileNearestRank(sorted, 0.50),
                p95Ms = percentileNearestRank(sorted, 0.95)
            )
        }.sortedWith(
            compareByDescending<StageTimingStat> { it.p95Ms }
                .thenByDescending { it.medianMs }
                .thenBy { it.stageCode }
        ).take(maxRows)

        return SlowestStagesSummary(
            windowLabel = windowLabel,
            operationCountSampled = operations.size,
            minSamplesRequired = minSamplesPerStage,
            stats = stats
        )
    }

    internal fun percentileNearestRank(sortedAsc: List<Long>, p: Double): Long {
        if (sortedAsc.isEmpty()) return 0L
        val clamped = p.coerceIn(0.0, 1.0)
        val index = (ceil(clamped * sortedAsc.size).toInt() - 1).coerceIn(0, sortedAsc.lastIndex)
        return sortedAsc[index]
    }
}
