package com.example.sentinel.domain.repository

import com.example.sentinel.engine.file.BatchScanItemRecord
import com.example.sentinel.engine.file.BatchScanRecord
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf

interface BatchScanRepository {
    fun observeRecentBatches(limit: Int = 10): Flow<List<BatchScanRecord>> = flowOf(emptyList())
    fun observeBatchById(batchId: String): Flow<BatchScanRecord?> = flowOf(null)
    suspend fun getBatchById(batchId: String): BatchScanRecord? = null
    suspend fun createBatch(batch: BatchScanRecord) {}
    suspend fun updateBatch(batch: BatchScanRecord) {}
    suspend fun updateItem(item: BatchScanItemRecord) {}
    suspend fun recoverInterruptedBatches(): Int = 0
    suspend fun deleteBatch(batchId: String) {}
}
