package com.example.sentinel.core.designsystem

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

data class ChartSegment(
    val label: String,
    val count: Int,
    val color: Color
)

data class HorizontalBarItem(
    val label: String,
    val primaryValue: Int,
    val secondaryValue: Int = 0,
    val valueText: String,
    val primaryColor: Color,
    val secondaryColor: Color? = null,
    val monospaceLabel: Boolean = false
)

data class OverviewMetricTileData(
    val label: String,
    val value: String,
    val supportingText: String,
    val accentColor: Color,
    val containerColor: Color,
    val testTag: String
)

/**
 * Compact, truthful 2x2 (or 4-up on wide displays) numeric overview strip.
 * Never computes or implies a universal security score.
 */
@Composable
fun CompactMetricGrid(
    tiles: List<OverviewMetricTileData>,
    modifier: Modifier = Modifier
) {
    val layout = LocalSentinelLayout.current
    val useSingleRow = !layout.isCompactSmall && layout.widthClass != SentinelWidthClass.COMPACT && tiles.size <= 4

    if (useSingleRow) {
        Row(
            modifier = modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            tiles.forEach { tile ->
                MetricTileCell(
                    tile = tile,
                    modifier = Modifier.weight(1f)
                )
            }
        }
    } else {
        Column(
            modifier = modifier.fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            tiles.chunked(2).forEach { rowTiles ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    rowTiles.forEach { tile ->
                        MetricTileCell(
                            tile = tile,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    if (rowTiles.size == 1) {
                        Spacer(modifier = Modifier.weight(1f))
                    }
                }
            }
        }
    }
}

@Composable
private fun MetricTileCell(
    tile: OverviewMetricTileData,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(tile.containerColor)
            .padding(horizontal = 12.dp, vertical = 10.dp)
            .testTag(tile.testTag)
            .semantics(mergeDescendants = true) {
                contentDescription = "${tile.label}: ${tile.value}, ${tile.supportingText}"
            }
    ) {
        Text(
            text = tile.value,
            style = MaterialTheme.typography.titleLarge,
            fontWeight = FontWeight.SemiBold,
            color = tile.accentColor,
            maxLines = 1
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = tile.label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = FontWeight.Medium,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
        Text(
            text = tile.supportingText,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Proportional multi-segment horizontal bar driven strictly by real integer counts.
 * Renders a calm empty notice when all counts are zero.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SegmentedDistributionBar(
    segments: List<ChartSegment>,
    emptyMessage: String,
    modifier: Modifier = Modifier,
    title: String? = null,
    subtitle: String? = null,
    barTestTag: String? = null
) {
    val activeSegments = segments.filter { it.count > 0 }
    val total = activeSegments.sumOf { it.count }
    val trackColor = LocalSentinelColors.current.subtleSurface

    Column(
        modifier = modifier
            .fillMaxWidth()
            .then(if (barTestTag != null) Modifier.testTag(barTestTag) else Modifier)
    ) {
        if (title != null) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface
            )
        }
        if (subtitle != null) {
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (title != null || subtitle != null) {
            Spacer(modifier = Modifier.height(8.dp))
        }

        if (total <= 0) {
            Text(
                text = emptyMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            return
        }

        val summaryDesc = activeSegments.joinToString(", ") { "${it.label}: ${it.count}" }
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(10.dp)
                .clip(RoundedCornerShape(100.dp))
                .semantics { contentDescription = summaryDesc }
        ) {
            drawRoundRect(
                color = trackColor,
                size = size,
                cornerRadius = CornerRadius(size.height / 2f, size.height / 2f)
            )
            val gapPx = if (activeSegments.size > 1) 2.dp.toPx() else 0f
            val availableWidth = (size.width - gapPx * (activeSegments.size - 1)).coerceAtLeast(1f)
            var currentX = 0f
            activeSegments.forEachIndexed { idx, seg ->
                val fraction = seg.count.toFloat() / total.toFloat()
                val segWidth = if (idx == activeSegments.lastIndex) {
                    (size.width - currentX).coerceAtLeast(0f)
                } else {
                    (availableWidth * fraction).coerceAtLeast(4.dp.toPx())
                }
                if (segWidth > 0f) {
                    drawRoundRect(
                        color = seg.color,
                        topLeft = Offset(currentX, 0f),
                        size = Size(segWidth, size.height),
                        cornerRadius = CornerRadius(size.height / 2f, size.height / 2f)
                    )
                    currentX += segWidth + gapPx
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            activeSegments.forEach { seg ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(seg.color)
                    )
                    Text(
                        text = "${seg.label} (${seg.count})",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

/**
 * Clean horizontal bar chart for real counts (e.g., permission categories, top observed domains).
 * Supports an optional background secondary bar (e.g., requested vs allowed permissions).
 */
@Composable
fun HorizontalCountBarList(
    items: List<HorizontalBarItem>,
    emptyMessage: String,
    modifier: Modifier = Modifier,
    chartTestTag: String? = null
) {
    val trackColor = LocalSentinelColors.current.subtleSurface
    if (items.isEmpty()) {
        Text(
            text = emptyMessage,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = modifier.then(if (chartTestTag != null) Modifier.testTag(chartTestTag) else Modifier)
        )
        return
    }

    val maxCount = items.maxOf { maxOf(it.primaryValue, it.secondaryValue) }.coerceAtLeast(1)

    Column(
        modifier = modifier
            .fillMaxWidth()
            .then(if (chartTestTag != null) Modifier.testTag(chartTestTag) else Modifier),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        items.forEach { item ->
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .semantics(mergeDescendants = true) {
                        contentDescription = "${item.label}: ${item.valueText}"
                    }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = item.label,
                        style = if (item.monospaceLabel) {
                            MaterialTheme.typography.bodySmall.copy(
                                fontFamily = JetBrainsMonoFontFamily,
                                fontWeight = FontWeight.Medium
                            )
                        } else {
                            MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium)
                        },
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 8.dp)
                    )
                    Text(
                        text = item.valueText,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Spacer(modifier = Modifier.height(4.dp))
                Canvas(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(RoundedCornerShape(100.dp))
                ) {
                    drawRoundRect(
                        color = trackColor,
                        size = size,
                        cornerRadius = CornerRadius(size.height / 2f, size.height / 2f)
                    )
                    if (item.secondaryValue > 0 && item.secondaryColor != null) {
                        val secRatio = (item.secondaryValue.toFloat() / maxCount.toFloat()).coerceIn(0.04f, 1f)
                        drawRoundRect(
                            color = item.secondaryColor,
                            size = Size(size.width * secRatio, size.height),
                            cornerRadius = CornerRadius(size.height / 2f, size.height / 2f)
                        )
                    }
                    if (item.primaryValue > 0) {
                        val priRatio = (item.primaryValue.toFloat() / maxCount.toFloat()).coerceIn(0.04f, 1f)
                        drawRoundRect(
                            color = item.primaryColor,
                            size = Size(size.width * priRatio, size.height),
                            cornerRadius = CornerRadius(size.height / 2f, size.height / 2f)
                        )
                    }
                }
            }
        }
    }
}

/**
 * Chronological status dot strip for actual recorded DNS observations.
 * Displays exact allowed/blocked markers in time order with zero invented traffic.
 */
@Composable
fun ActivityDotTimelineBar(
    entries: List<Boolean>, // true = blocked/flagged, false = allowed/clean
    blockedLabel: String,
    allowedLabel: String,
    emptyMessage: String,
    modifier: Modifier = Modifier,
    testTagName: String? = null
) {
    val colors = LocalSentinelColors.current
    val trackColor = colors.subtleSurface

    if (entries.isEmpty()) {
        Text(
            text = emptyMessage,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = modifier.then(if (testTagName != null) Modifier.testTag(testTagName) else Modifier)
        )
        return
    }

    val blockedCount = entries.count { it }
    val allowedCount = entries.size - blockedCount

    Column(
        modifier = modifier
            .fillMaxWidth()
            .then(if (testTagName != null) Modifier.testTag(testTagName) else Modifier)
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .background(trackColor)
                .padding(horizontal = 10.dp, vertical = 10.dp)
        ) {
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(26.dp)
                    .semantics {
                        contentDescription = "$allowedCount $allowedLabel, $blockedCount $blockedLabel across ${entries.size} recorded checks"
                    }
            ) {
                val count = entries.size
                val gap = 3.dp.toPx()
                val slotWidth = ((size.width - gap * (count - 1).coerceAtLeast(0)) / count).coerceAtLeast(4f)
                // Draw chronological baseline
                drawLine(
                    color = colors.mutedFg.copy(alpha = 0.25f),
                    start = Offset(0f, size.height / 2f),
                    end = Offset(size.width, size.height / 2f),
                    strokeWidth = 1.5.dp.toPx()
                )
                // Oldest on left, newest on right
                val chronological = entries.reversed()
                chronological.forEachIndexed { idx, isBlocked ->
                    val x = idx * (slotWidth + gap)
                    val barHeight = if (isBlocked) size.height * 0.92f else size.height * 0.52f
                    val y = size.height - barHeight
                    drawRoundRect(
                        color = if (isBlocked) colors.criticalFg else colors.positiveFg,
                        topLeft = Offset(x, y),
                        size = Size(slotWidth.coerceAtMost(14.dp.toPx()), barHeight),
                        cornerRadius = CornerRadius(3f, 3f)
                    )
                }
            }
        }
        Spacer(modifier = Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "Oldest",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = "$allowedCount $allowedLabel · $blockedCount $blockedLabel",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = "Latest",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

/**
 * Compact labeled token chip used in URL anatomy diagrams and file metadata strips.
 */
@Composable
fun DiagramTokenBox(
    partLabel: String,
    partValue: String,
    containerColor: Color,
    valueColor: Color,
    modifier: Modifier = Modifier
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(containerColor)
            .padding(horizontal = 9.dp, vertical = 6.dp)
            .semantics(mergeDescendants = true) {
                contentDescription = "$partLabel: $partValue"
            }
    ) {
        Text(
            text = partLabel.uppercase(),
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Text(
            text = partValue,
            style = MaterialTheme.typography.bodySmall.copy(
                fontFamily = JetBrainsMonoFontFamily,
                fontWeight = FontWeight.Medium
            ),
            color = valueColor,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis
        )
    }
}

/**
 * Compact daily stacked bar chart for Home security activity (V1).
 *
 * Keeps File checks, Link checks, and Device checks strictly separated in stacked segments
 * and renders security alerts as a distinct overhead warning marker (never double-counted
 * inside the check bar). Tapping any day selects that day for inline breakdown and
 * Activity drill-down.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DailyActivityTrendChart(
    buckets: List<com.example.sentinel.engine.analytics.DailyActivityBucket>,
    selectedDayIso: String?,
    onSelectDay: (com.example.sentinel.engine.analytics.DailyActivityBucket) -> Unit,
    modifier: Modifier = Modifier,
    chartTestTag: String = "home_activity_trend_chart"
) {
    val colors = LocalSentinelColors.current
    val fileColor = MaterialTheme.colorScheme.primary
    val linkColor = colors.infoFg
    val deviceColor = colors.positiveFg
    val alertColor = colors.warningFg
    val trackColor = colors.subtleSurface
    val selectedHighlight = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
    val outlineColor = MaterialTheme.colorScheme.outlineVariant

    val maxDailyChecks = buckets.maxOfOrNull { it.totalChecks }?.coerceAtLeast(1) ?: 1
    val isCompact30 = buckets.size > 10

    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag(chartTestTag)
    ) {
        // Interactive day columns with Canvas bars
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(112.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(trackColor)
                .padding(horizontal = 6.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(if (isCompact30) 2.dp else 4.dp),
            verticalAlignment = Alignment.Bottom
        ) {
            buckets.forEach { bucket ->
                val isSelected = bucket.localDateIso == selectedDayIso
                val dayDesc = buildString {
                    append(bucket.fullDateLabel)
                    append(": ")
                    append("${bucket.fileChecks} files, ${bucket.linkChecks} links, ${bucket.deviceAudits} device checks")
                    if (bucket.securityAlerts > 0) {
                        append(", ${bucket.securityAlerts} alerts")
                    }
                }
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(96.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(if (isSelected) selectedHighlight else Color.Transparent)
                        .clickable { onSelectDay(bucket) }
                        .testTag("home_trend_day_${bucket.localDateIso}")
                        .semantics { contentDescription = dayDesc },
                    contentAlignment = Alignment.BottomCenter
                ) {
                    Canvas(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(88.dp)
                            .padding(horizontal = if (isCompact30) 0.5.dp else 4.dp, vertical = 2.dp)
                    ) {
                        val baselineY = size.height - 2.dp.toPx()
                        val alertZoneTop = 10.dp.toPx()
                        val maxBarHeight = (baselineY - alertZoneTop).coerceAtLeast(12f)
                        val barWidth = size.width.coerceAtLeast(2.dp.toPx())

                        // Baseline tick
                        drawLine(
                            color = outlineColor.copy(alpha = 0.5f),
                            start = Offset(0f, baselineY),
                            end = Offset(size.width, baselineY),
                            strokeWidth = 1.dp.toPx()
                        )

                        if (bucket.totalChecks > 0) {
                            val totalBarHeight = ((bucket.totalChecks.toFloat() / maxDailyChecks.toFloat()) * maxBarHeight)
                                .coerceAtLeast(6.dp.toPx())
                            var currentTop = baselineY

                            val series = listOf(
                                bucket.fileChecks to fileColor,
                                bucket.linkChecks to linkColor,
                                bucket.deviceAudits to deviceColor
                            ).filter { it.first > 0 }

                            series.forEach { (count, segColor) ->
                                val segHeight = ((count.toFloat() / bucket.totalChecks.toFloat()) * totalBarHeight)
                                    .coerceAtLeast(3.dp.toPx())
                                currentTop = (currentTop - segHeight).coerceAtLeast(alertZoneTop)
                                drawRoundRect(
                                    color = segColor,
                                    topLeft = Offset(0f, currentTop),
                                    size = Size(barWidth, segHeight),
                                    cornerRadius = CornerRadius(3.dp.toPx(), 3.dp.toPx())
                                )
                            }
                        }

                        // Distinct alert marker dot above bar when security alerts exist
                        if (bucket.securityAlerts > 0) {
                            val dotRadius = if (isCompact30) 2.2.dp.toPx() else 3.5.dp.toPx()
                            drawCircle(
                                color = alertColor,
                                radius = dotRadius,
                                center = Offset(size.width / 2f, dotRadius + 1.dp.toPx())
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(6.dp))

        // Day axis labels (all 7 labels in 7-day mode; start / mid / today in 30-day mode)
        if (!isCompact30) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                buckets.forEach { bucket ->
                    Text(
                        text = bucket.shortDayLabel,
                        style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                        color = if (bucket.localDateIso == selectedDayIso) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        fontWeight = if (bucket.localDateIso == selectedDayIso) FontWeight.SemiBold else FontWeight.Normal,
                        maxLines = 1,
                        overflow = TextOverflow.Clip,
                        modifier = Modifier.weight(1f),
                        textAlign = androidx.compose.ui.text.style.TextAlign.Center
                    )
                }
            }
        } else if (buckets.size >= 3) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = buckets.first().shortDayLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = buckets[buckets.size / 2].shortDayLabel,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "Today",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        // Compact legend
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            TrendLegendItem(label = "Files", color = fileColor)
            TrendLegendItem(label = "Links", color = linkColor)
            TrendLegendItem(label = "Device", color = deviceColor)
            TrendLegendItem(label = "Alert", color = alertColor, isDot = true)
        }
    }
}

@Composable
private fun TrendLegendItem(
    label: String,
    color: Color,
    isDot: Boolean = false
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Box(
            modifier = Modifier
                .size(if (isDot) 7.dp else 8.dp)
                .clip(if (isDot) CircleShape else RoundedCornerShape(2.dp))
                .background(color)
        )
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

/**
 * Proportional horizontal execution waterfall chart for Diagnostics Operation Detail (V4).
 *
 * Uses persisted stage offsets and durations, keeping `Not timed` visually distinct from
 * measured `0 ms` stages and showing real status colors.
 */
@Composable
fun OperationWaterfallChart(
    waterfall: com.example.sentinel.engine.diagnostics.OperationWaterfallModel,
    modifier: Modifier = Modifier,
    chartTestTag: String = "op_waterfall_chart"
) {
    val colors = LocalSentinelColors.current
    val trackColor = colors.subtleSurface
    val outlineColor = MaterialTheme.colorScheme.outlineVariant

    if (waterfall.stages.isEmpty()) {
        Text(
            text = "No stage timing records available for this operation.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = modifier.testTag(chartTestTag)
        )
        return
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag(chartTestTag),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Total span: ${waterfall.totalSpanMs} ms · ${waterfall.stages.size} stage(s)",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            if (waterfall.overlapsDetected) {
                Text(
                    text = "Parallel stages",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.infoFg
                )
            }
        }

        waterfall.stages.forEach { bar ->
            val barColor = when (bar.status) {
                com.example.sentinel.engine.diagnostics.StepStatus.SUCCESS -> colors.positiveFg
                com.example.sentinel.engine.diagnostics.StepStatus.PARTIAL -> colors.warningFg
                com.example.sentinel.engine.diagnostics.StepStatus.FAILED -> colors.criticalFg
                com.example.sentinel.engine.diagnostics.StepStatus.SKIPPED,
                com.example.sentinel.engine.diagnostics.StepStatus.CANCELLED -> colors.mutedFg
                com.example.sentinel.engine.diagnostics.StepStatus.STARTED -> colors.infoFg
            }
            val desc = "${bar.sequenceNo}. ${bar.stageLabel}: ${bar.status.name}, ${bar.durationLabel}, offset +${bar.startOffsetMs} ms"

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("op_waterfall_row_${bar.sequenceNo}")
                    .semantics(mergeDescendants = true) { contentDescription = desc }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "${bar.sequenceNo}. ${bar.stageLabel}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 8.dp)
                    )
                    Text(
                        text = bar.durationLabel,
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                        color = if (bar.isTimed) MaterialTheme.colorScheme.onSurfaceVariant else colors.warningFg
                    )
                }
                Spacer(modifier = Modifier.height(3.dp))
                Canvas(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(10.dp)
                        .clip(RoundedCornerShape(100.dp))
                ) {
                    drawRoundRect(
                        color = trackColor,
                        size = size,
                        cornerRadius = CornerRadius(size.height / 2f, size.height / 2f)
                    )
                    val startX = (bar.startFraction * size.width).coerceIn(0f, (size.width - 4.dp.toPx()).coerceAtLeast(0f))
                    if (bar.isTimed) {
                        val minTick = 4.dp.toPx()
                        val rawW = bar.widthFraction * size.width
                        val barW = rawW.coerceAtLeast(minTick).coerceAtMost((size.width - startX).coerceAtLeast(0f))
                        if (barW > 0f) {
                            drawRoundRect(
                                color = barColor,
                                topLeft = Offset(startX, 0f),
                                size = Size(barW, size.height),
                                cornerRadius = CornerRadius(size.height / 2f, size.height / 2f)
                            )
                        }
                    } else {
                        // Distinct hollow marker for untimed / running steps
                        drawRoundRect(
                            color = outlineColor,
                            topLeft = Offset(startX, 1.dp.toPx()),
                            size = Size(12.dp.toPx().coerceAtMost((size.width - startX).coerceAtLeast(0f)), size.height - 2.dp.toPx()),
                            cornerRadius = CornerRadius(size.height / 2f, size.height / 2f),
                            style = androidx.compose.ui.graphics.drawscope.Stroke(width = 1.5.dp.toPx())
                        )
                    }
                }
            }
        }
    }
}

/**
 * Interactive spatial density strip showing where extracted printable strings occur across
 * the scanned prefix of a file (V3).
 *
 * Never claims maliciousness or code regions; tapping any bucket filters the strings list to
 * that byte range and optionally jumps to the 16-byte aligned Hex viewer offset.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun StringDensityStripChart(
    profile: com.example.sentinel.engine.file.StringDensityProfile,
    selectedBucketIndex: Int?,
    onSelectBucket: (Int?) -> Unit,
    onJumpToHexOffset: ((Long) -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    val colors = LocalSentinelColors.current
    val primaryColor = MaterialTheme.colorScheme.primary
    val selectedColor = MaterialTheme.colorScheme.tertiary
    val trackColor = colors.subtleSurface
    val selectedBg = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)

    Column(
        modifier = modifier
            .fillMaxWidth()
            .testTag("strings_density_strip")
    ) {
        Text(
            text = "Where readable strings occur",
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = "Shows where extracted printable strings occur — not maliciousness or code regions.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(modifier = Modifier.height(8.dp))

        if (profile.buckets.isEmpty() || profile.includedStringCount == 0) {
            Text(
                text = "No extracted strings available to map across the scanned byte range.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("strings_density_empty")
            )
            return
        }

        val maxCount = profile.maxBucketCount.coerceAtLeast(1)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(64.dp)
                .clip(RoundedCornerShape(10.dp))
                .background(trackColor)
                .padding(horizontal = 6.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(2.dp),
            verticalAlignment = Alignment.Bottom
        ) {
            profile.buckets.forEach { bucket ->
                val isSelected = selectedBucketIndex == bucket.index
                val rangeLabel = "0x%X to 0x%X".format(bucket.startOffsetBytes, bucket.endOffsetExclusiveBytes)
                val desc = "Region ${bucket.index + 1}, $rangeLabel: ${bucket.stringCount} strings"
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(52.dp)
                        .clip(RoundedCornerShape(4.dp))
                        .background(if (isSelected) selectedBg else Color.Transparent)
                        .clickable {
                            onSelectBucket(if (isSelected) null else bucket.index)
                        }
                        .testTag("strings_density_bucket_${bucket.index}")
                        .semantics { contentDescription = desc },
                    contentAlignment = Alignment.BottomCenter
                ) {
                    Canvas(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .padding(vertical = 2.dp)
                    ) {
                        if (bucket.stringCount > 0) {
                            val ratio = (bucket.stringCount.toFloat() / maxCount.toFloat()).coerceIn(0.12f, 1f)
                            val barH = size.height * ratio
                            drawRoundRect(
                                color = if (isSelected) selectedColor else primaryColor,
                                topLeft = Offset(0f, size.height - barH),
                                size = Size(size.width.coerceAtLeast(2.dp.toPx()), barH),
                                cornerRadius = CornerRadius(2.dp.toPx(), 2.dp.toPx())
                            )
                        } else {
                            drawRoundRect(
                                color = colors.mutedFg.copy(alpha = 0.22f),
                                topLeft = Offset(0f, size.height - 2.dp.toPx()),
                                size = Size(size.width.coerceAtLeast(2.dp.toPx()), 2.dp.toPx()),
                                cornerRadius = CornerRadius(1.dp.toPx(), 1.dp.toPx())
                            )
                        }
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(4.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "0x000000",
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = "${profile.includedStringCount} string(s) across ${profile.bucketCount} regions",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Text(
                text = "0x%06X".format(profile.bytesScanned),
                style = MaterialTheme.typography.labelSmall.copy(fontFamily = JetBrainsMonoFontFamily),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        val activeBucket = selectedBucketIndex?.let { idx -> profile.buckets.getOrNull(idx) }
        if (activeBucket != null) {
            Spacer(modifier = Modifier.height(8.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(MaterialTheme.colorScheme.surfaceContainerLow)
                    .padding(horizontal = 10.dp, vertical = 8.dp)
                    .testTag("strings_density_selected_range")
            ) {
                Text(
                    text = "Region 0x%06X–0x%06X · %d string(s)".format(
                        activeBucket.startOffsetBytes,
                        activeBucket.endOffsetExclusiveBytes,
                        activeBucket.stringCount
                    ),
                    style = MaterialTheme.typography.labelMedium.copy(fontFamily = JetBrainsMonoFontFamily),
                    color = MaterialTheme.colorScheme.onSurface
                )
                Spacer(modifier = Modifier.height(4.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    if (onJumpToHexOffset != null) {
                        androidx.compose.material3.TextButton(
                            onClick = { onJumpToHexOffset(activeBucket.alignedHexOffset) },
                            modifier = Modifier.testTag("strings_density_jump_hex_button")
                        ) {
                            Text("Jump to Hex @ 0x%06X".format(activeBucket.alignedHexOffset))
                        }
                    }
                    androidx.compose.material3.TextButton(
                        onClick = { onSelectBucket(null) },
                        modifier = Modifier.testTag("strings_density_clear_range")
                    ) {
                        Text("Clear range")
                    }
                }
            }
        }
    }
}


