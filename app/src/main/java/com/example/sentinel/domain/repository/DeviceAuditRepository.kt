package com.example.sentinel.domain.repository

import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.device.DeviceAuditSummary
import com.example.sentinel.engine.model.SecurityEvent
import kotlinx.coroutines.flow.Flow

interface DeviceAuditRepository {
    fun observeLatestAudit(): Flow<DeviceAuditRecord?>
    fun observeAuditHistory(limit: Int = 10): Flow<List<DeviceAuditSummary>>
    fun observeAuditById(auditId: String): Flow<DeviceAuditRecord?>
    fun observePreviousAudit(beforeCompletedAtUtcMs: Long): Flow<DeviceAuditRecord?> =
        kotlinx.coroutines.flow.flowOf(null)
    fun observeAuditCount(): Flow<Int> = kotlinx.coroutines.flow.flowOf(0)
    fun observeAuditTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>> = kotlinx.coroutines.flow.flowOf(emptyList())
    suspend fun getLatestAudit(): DeviceAuditRecord?
    suspend fun saveAuditBundle(
        record: DeviceAuditRecord,
        securityEvent: SecurityEvent
    )
}
