package com.example.sentinel.domain.repository

import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.url.ReputationHit
import com.example.sentinel.engine.url.UrlScanRecord
import kotlinx.coroutines.flow.Flow

interface ReputationProvider {
    val providerId: String
    val displayName: String
    suspend fun lookup(
        normalizedUrl: String,
        asciiHost: String,
        extractedIp: String?
    ): List<ReputationHit>
}

interface UrlScanRepository {
    fun observeRecentScans(limit: Int = 50): Flow<List<UrlScanRecord>>
    fun observeScanCount(): Flow<Int>
    fun observeScanTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = kotlinx.coroutines.flow.flowOf(emptyList())
    suspend fun saveScanBundle(
        record: UrlScanRecord,
        extractedDomain: String?,
        extractedIp: String?,
        securityEvent: SecurityEvent
    )
    suspend fun deleteScan(scanId: String)
}
