package com.example.sentinel.data.local.db.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import androidx.room.Update
import com.example.sentinel.data.local.db.entity.ScanBatchEntity
import com.example.sentinel.data.local.db.entity.ScanBatchItemEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface BatchScanDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertBatch(batch: ScanBatchEntity)

    @Update
    suspend fun updateBatch(batch: ScanBatchEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertItems(items: List<ScanBatchItemEntity>)

    @Update
    suspend fun updateItem(item: ScanBatchItemEntity)

    @Query("SELECT * FROM scan_batches ORDER BY started_at_utc_ms DESC LIMIT :limit")
    fun observeRecentBatches(limit: Int): Flow<List<ScanBatchEntity>>

    @Query("SELECT * FROM scan_batches WHERE id = :batchId LIMIT 1")
    fun observeBatchById(batchId: String): Flow<ScanBatchEntity?>

    @Query("SELECT * FROM scan_batches WHERE id = :batchId LIMIT 1")
    suspend fun getBatchById(batchId: String): ScanBatchEntity?

    @Query("SELECT * FROM scan_batch_items WHERE batch_id = :batchId ORDER BY sequence_no ASC")
    fun observeItemsForBatch(batchId: String): Flow<List<ScanBatchItemEntity>>

    @Query("SELECT * FROM scan_batch_items WHERE batch_id = :batchId ORDER BY sequence_no ASC")
    suspend fun getItemsForBatch(batchId: String): List<ScanBatchItemEntity>

    @Query("SELECT * FROM scan_batch_items WHERE batch_id IN (:batchIds) ORDER BY batch_id ASC, sequence_no ASC")
    suspend fun getItemsForBatches(batchIds: List<String>): List<ScanBatchItemEntity>

    @Query("SELECT COUNT(*) FROM scan_batches")
    suspend fun countBatches(): Int

    @Query(
        """
        UPDATE scan_batch_items
        SET status = 'INTERRUPTED',
            completed_at_utc_ms = :nowUtcMs,
            error_code = COALESCE(error_code, 'BATCH_INTERRUPTED'),
            error_message = COALESCE(error_message, 'Interrupted before completion because the app closed.')
        WHERE status IN ('QUEUED', 'SCANNING')
        """
    )
    suspend fun markUnfinishedItemsInterrupted(nowUtcMs: Long): Int

    @Query(
        """
        UPDATE scan_batches
        SET status = 'INTERRUPTED',
            completed_at_utc_ms = COALESCE(completed_at_utc_ms, :nowUtcMs)
        WHERE status = 'RUNNING'
        """
    )
    suspend fun markRunningBatchesInterrupted(nowUtcMs: Long): Int

    @Transaction
    suspend fun recoverInterruptedBatches(nowUtcMs: Long): Int {
        markUnfinishedItemsInterrupted(nowUtcMs)
        return markRunningBatchesInterrupted(nowUtcMs)
    }

    @Query("DELETE FROM scan_batches WHERE id = :batchId")
    suspend fun deleteBatch(batchId: String)
}
