package com.example.sentinel.data.repository

import androidx.room.withTransaction
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.ScanBatchEntity
import com.example.sentinel.data.local.db.entity.ScanBatchItemEntity
import com.example.sentinel.domain.repository.BatchScanRepository
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.file.BatchItemStatus
import com.example.sentinel.engine.file.BatchScanItemRecord
import com.example.sentinel.engine.file.BatchScanRecord
import com.example.sentinel.engine.file.BatchScanStatus
import com.example.sentinel.engine.model.Verdict
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map

class RoomBatchScanRepository(
    private val database: SentinelDatabase,
    private val clock: SentinelClock
) : BatchScanRepository {

    private val dao = database.batchScanDao()

    override fun observeRecentBatches(limit: Int): Flow<List<BatchScanRecord>> {
        return dao.observeRecentBatches(limit).map { batches ->
            if (batches.isEmpty()) {
                emptyList()
            } else {
                val allItems = dao.getItemsForBatches(batches.map { it.id })
                    .groupBy { it.batchId }
                batches.map { batch ->
                    batch.toDomain(allItems[batch.id].orEmpty().map { it.toDomain() })
                }
            }
        }
    }

    override fun observeBatchById(batchId: String): Flow<BatchScanRecord?> {
        return combine(
            dao.observeBatchById(batchId),
            dao.observeItemsForBatch(batchId)
        ) { batch, items ->
            batch?.toDomain(items.map { it.toDomain() })
        }
    }

    override suspend fun getBatchById(batchId: String): BatchScanRecord? {
        val batch = dao.getBatchById(batchId) ?: return null
        val items = dao.getItemsForBatch(batchId).map { it.toDomain() }
        return batch.toDomain(items)
    }

    override suspend fun createBatch(batch: BatchScanRecord) {
        database.withTransaction {
            dao.insertBatch(batch.toEntity())
            if (batch.items.isNotEmpty()) {
                dao.insertItems(batch.items.map { it.toEntity() })
            }
        }
    }

    override suspend fun updateBatch(batch: BatchScanRecord) {
        dao.updateBatch(batch.toEntity())
    }

    override suspend fun updateItem(item: BatchScanItemRecord) {
        dao.updateItem(item.toEntity())
    }

    override suspend fun recoverInterruptedBatches(): Int {
        return dao.recoverInterruptedBatches(clock.nowUtcMs())
    }

    override suspend fun deleteBatch(batchId: String) {
        dao.deleteBatch(batchId)
    }

    private fun ScanBatchEntity.toDomain(items: List<BatchScanItemRecord>): BatchScanRecord =
        BatchScanRecord(
            id = id,
            startedAtUtcMs = startedAtUtcMs,
            completedAtUtcMs = completedAtUtcMs,
            status = BatchScanStatus.entries.firstOrNull { it.name == status }
                ?: BatchScanStatus.INTERRUPTED,
            totalCount = totalCount,
            completedCount = completedCount,
            failedCount = failedCount,
            skippedCount = skippedCount,
            cancelledCount = cancelledCount,
            flaggedCount = flaggedCount,
            totalBytesProcessed = totalBytesProcessed,
            operationId = operationId,
            items = items
        )

    private fun BatchScanRecord.toEntity(): ScanBatchEntity = ScanBatchEntity(
        id = id,
        startedAtUtcMs = startedAtUtcMs,
        completedAtUtcMs = completedAtUtcMs,
        status = status.name,
        totalCount = totalCount,
        completedCount = completedCount,
        failedCount = failedCount,
        skippedCount = skippedCount,
        cancelledCount = cancelledCount,
        flaggedCount = flaggedCount,
        totalBytesProcessed = totalBytesProcessed,
        operationId = operationId
    )

    private fun ScanBatchItemEntity.toDomain(): BatchScanItemRecord = BatchScanItemRecord(
        id = id,
        batchId = batchId,
        sequenceNo = sequenceNo,
        uriString = uriString,
        displayName = displayName,
        declaredSizeBytes = declaredSizeBytes,
        status = BatchItemStatus.entries.firstOrNull { it.name == status }
            ?: BatchItemStatus.INTERRUPTED,
        analysisId = analysisId,
        verdict = verdict?.let { v -> Verdict.entries.firstOrNull { it.name == v } },
        errorCode = errorCode,
        errorMessage = errorMessage,
        startedAtUtcMs = startedAtUtcMs,
        completedAtUtcMs = completedAtUtcMs
    )

    private fun BatchScanItemRecord.toEntity(): ScanBatchItemEntity = ScanBatchItemEntity(
        id = id,
        batchId = batchId,
        sequenceNo = sequenceNo,
        uriString = uriString,
        displayName = displayName,
        declaredSizeBytes = declaredSizeBytes,
        status = status.name,
        analysisId = analysisId,
        verdict = verdict?.name,
        errorCode = errorCode,
        errorMessage = errorMessage,
        startedAtUtcMs = startedAtUtcMs,
        completedAtUtcMs = completedAtUtcMs
    )
}
