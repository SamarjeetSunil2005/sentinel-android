package com.example.sentinel.domain.usecase

import com.example.sentinel.domain.repository.DeviceAuditRepository
import com.example.sentinel.domain.repository.EventRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.UrlScanRepository
import com.example.sentinel.engine.analytics.ActivityTrendAggregator
import com.example.sentinel.engine.analytics.ActivityTrendRange
import com.example.sentinel.engine.analytics.ActivityTrendReport
import com.example.sentinel.engine.common.SentinelClock
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOf
import java.time.ZoneId

/**
 * Observes persisted local security checks across FileSleuth, PhishLens, Device Security,
 * and distinct security alerts over a bounded 7-day or 30-day local-calendar window (V1).
 */
class ObserveActivityTrendUseCase(
    private val fileRepository: FileAnalysisRepository,
    private val urlScanRepository: UrlScanRepository?,
    private val deviceAuditRepository: DeviceAuditRepository?,
    private val eventRepository: EventRepository,
    private val clock: SentinelClock,
    private val zoneIdProvider: () -> ZoneId = { ZoneId.systemDefault() }
) {
    operator fun invoke(range: ActivityTrendRange): Flow<ActivityTrendReport> {
        val now = clock.nowUtcMs()
        val zoneId = zoneIdProvider()
        val (windowStart, windowEndExclusive) = ActivityTrendAggregator.computeWindowBoundsUtcMs(
            nowUtcMs = now,
            range = range,
            zoneId = zoneId
        )

        val fileFlow = fileRepository.observeAnalysisTimestampsInRange(windowStart, windowEndExclusive)
        val urlFlow = urlScanRepository?.observeScanTimestampsInRange(windowStart, windowEndExclusive)
            ?: flowOf(emptyList())
        val auditFlow = deviceAuditRepository?.observeAuditTimestampsInRange(windowStart, windowEndExclusive)
            ?: flowOf(emptyList())
        val alertFlow = eventRepository.observeAlertTimestampsInRange(windowStart, windowEndExclusive)
        val retainedAuditCountFlow = deviceAuditRepository?.observeAuditCount() ?: flowOf(0)

        return combine(
            fileFlow,
            urlFlow,
            auditFlow,
            alertFlow,
            retainedAuditCountFlow
        ) { fileTs, urlTs, auditTs, alertTs, retainedAudits ->
            ActivityTrendAggregator.aggregate(
                nowUtcMs = now,
                range = range,
                zoneId = zoneId,
                fileAnalysisTimestampsUtcMs = fileTs,
                urlScanTimestampsUtcMs = urlTs,
                deviceAuditTimestampsUtcMs = auditTs,
                alertEventTimestampsUtcMs = alertTs,
                retainedDeviceAuditCount = retainedAudits
            )
        }
    }
}
