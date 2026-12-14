package com.example.sentinel.engine.analytics

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

enum class ActivityTrendRange(val days: Int, val label: String, val testTag: String) {
    SEVEN_DAYS(7, "7 days", "home_trend_range_7d"),
    THIRTY_DAYS(30, "30 days", "home_trend_range_30d")
}

data class DailyActivityBucket(
    val localDateIso: String,
    val shortDayLabel: String,
    val fullDateLabel: String,
    val dayStartUtcMs: Long,
    val dayEndExclusiveUtcMs: Long,
    val fileChecks: Int,
    val linkChecks: Int,
    val deviceAudits: Int,
    val securityAlerts: Int
) {
    val totalChecks: Int
        get() = fileChecks + linkChecks + deviceAudits

    val hasAnyActivity: Boolean
        get() = totalChecks > 0 || securityAlerts > 0
}

data class ActivityTrendReport(
    val range: ActivityTrendRange,
    val windowStartUtcMs: Long,
    val windowEndExclusiveUtcMs: Long,
    val buckets: List<DailyActivityBucket>,
    val totalFileChecks: Int,
    val totalLinkChecks: Int,
    val totalDeviceAudits: Int,
    val totalAlerts: Int,
    val maxDailyChecks: Int,
    val partialRetentionNotice: String? = null
) {
    val totalChecks: Int
        get() = totalFileChecks + totalLinkChecks + totalDeviceAudits

    val isEmpty: Boolean
        get() = totalChecks == 0 && totalAlerts == 0
}

/**
 * Pure-Kotlin aggregator for Home security activity trends (V1).
 *
 * Guarantees:
 * - Buckets UTC epoch timestamps into the user's local calendar days via [ZoneId], handling
 *   midnight rollovers and DST transitions accurately.
 * - Keeps file checks (`file_analyses`), link checks (`url_scans`), device audits (`device_audits`),
 *   and security alerts (`security_events` with alert_state != NONE) strictly separated so
 *   a file check is never double-counted with its corresponding security event.
 * - Never fabricates activity or hides partial retention limits.
 */
object ActivityTrendAggregator {

    private val shortWeekdayFormatter = DateTimeFormatter.ofPattern("EEE", Locale.US)
    private val shortMonthDayFormatter = DateTimeFormatter.ofPattern("MMM d", Locale.US)
    private val fullDateFormatter = DateTimeFormatter.ofPattern("EEE, MMM d", Locale.US)

    /**
     * Returns `[windowStartUtcMs, windowEndExclusiveUtcMs)` covering exactly [range.days] local
     * calendar days ending with the local calendar day of [nowUtcMs] (inclusive).
     */
    fun computeWindowBoundsUtcMs(
        nowUtcMs: Long,
        range: ActivityTrendRange,
        zoneId: ZoneId
    ): Pair<Long, Long> {
        val today = Instant.ofEpochMilli(nowUtcMs).atZone(zoneId).toLocalDate()
        val startDate = today.minusDays((range.days - 1).toLong())
        val endExclusiveDate = today.plusDays(1)
        val startUtcMs = startDate.atStartOfDay(zoneId).toInstant().toEpochMilli()
        val endExclusiveUtcMs = endExclusiveDate.atStartOfDay(zoneId).toInstant().toEpochMilli()
        return startUtcMs to endExclusiveUtcMs
    }

    fun aggregate(
        nowUtcMs: Long,
        range: ActivityTrendRange,
        zoneId: ZoneId,
        fileAnalysisTimestampsUtcMs: List<Long>,
        urlScanTimestampsUtcMs: List<Long>,
        deviceAuditTimestampsUtcMs: List<Long>,
        alertEventTimestampsUtcMs: List<Long>,
        retainedDeviceAuditCount: Int = 0,
        partialRetentionNotice: String? = null
    ): ActivityTrendReport {
        val today = Instant.ofEpochMilli(nowUtcMs).atZone(zoneId).toLocalDate()
        val startDate = today.minusDays((range.days - 1).toLong())
        val (windowStartUtcMs, windowEndExclusiveUtcMs) = computeWindowBoundsUtcMs(nowUtcMs, range, zoneId)

        val fileCounts = HashMap<LocalDate, Int>()
        val linkCounts = HashMap<LocalDate, Int>()
        val deviceCounts = HashMap<LocalDate, Int>()
        val alertCounts = HashMap<LocalDate, Int>()

        fun bucketTimestamps(timestamps: List<Long>, target: HashMap<LocalDate, Int>) {
            for (ts in timestamps) {
                if (ts < windowStartUtcMs || ts >= windowEndExclusiveUtcMs) continue
                val date = Instant.ofEpochMilli(ts).atZone(zoneId).toLocalDate()
                if (!date.isBefore(startDate) && !date.isAfter(today)) {
                    target[date] = (target[date] ?: 0) + 1
                }
            }
        }

        bucketTimestamps(fileAnalysisTimestampsUtcMs, fileCounts)
        bucketTimestamps(urlScanTimestampsUtcMs, linkCounts)
        bucketTimestamps(deviceAuditTimestampsUtcMs, deviceCounts)
        bucketTimestamps(alertEventTimestampsUtcMs, alertCounts)

        val buckets = (0 until range.days).map { offset ->
            val date = startDate.plusDays(offset.toLong())
            val dayStart = date.atStartOfDay(zoneId).toInstant().toEpochMilli()
            val dayEndExclusive = date.plusDays(1).atStartOfDay(zoneId).toInstant().toEpochMilli()
            val shortLabel = if (range == ActivityTrendRange.SEVEN_DAYS) {
                if (date == today) "Today" else shortWeekdayFormatter.format(date)
            } else {
                shortMonthDayFormatter.format(date)
            }
            val fullLabel = if (date == today) {
                "Today (${shortMonthDayFormatter.format(date)})"
            } else {
                fullDateFormatter.format(date)
            }
            DailyActivityBucket(
                localDateIso = date.toString(),
                shortDayLabel = shortLabel,
                fullDateLabel = fullLabel,
                dayStartUtcMs = dayStart,
                dayEndExclusiveUtcMs = dayEndExclusive,
                fileChecks = fileCounts[date] ?: 0,
                linkChecks = linkCounts[date] ?: 0,
                deviceAudits = deviceCounts[date] ?: 0,
                securityAlerts = alertCounts[date] ?: 0
            )
        }

        val totalFiles = buckets.sumOf { it.fileChecks }
        val totalLinks = buckets.sumOf { it.linkChecks }
        val totalDevice = buckets.sumOf { it.deviceAudits }
        val totalAlerts = buckets.sumOf { it.securityAlerts }
        val maxDailyChecks = buckets.maxOfOrNull { it.totalChecks } ?: 0

        val effectiveNotice = partialRetentionNotice ?: if (retainedDeviceAuditCount >= MAX_RETAINED_DEVICE_AUDITS) {
            "Device check history retains the latest $MAX_RETAINED_DEVICE_AUDITS snapshots; older device checks may not appear in this window."
        } else {
            null
        }

        return ActivityTrendReport(
            range = range,
            windowStartUtcMs = windowStartUtcMs,
            windowEndExclusiveUtcMs = windowEndExclusiveUtcMs,
            buckets = buckets,
            totalFileChecks = totalFiles,
            totalLinkChecks = totalLinks,
            totalDeviceAudits = totalDevice,
            totalAlerts = totalAlerts,
            maxDailyChecks = maxDailyChecks,
            partialRetentionNotice = effectiveNotice
        )
    }

    private const val MAX_RETAINED_DEVICE_AUDITS = 10
}
