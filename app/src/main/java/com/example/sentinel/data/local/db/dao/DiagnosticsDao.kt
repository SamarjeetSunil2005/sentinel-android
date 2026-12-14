package com.example.sentinel.data.local.db.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.example.sentinel.data.local.db.entity.AuditLogEntity
import com.example.sentinel.data.local.db.entity.DiagnosticLogEntity
import com.example.sentinel.data.local.db.entity.OperationRunEntity
import com.example.sentinel.data.local.db.entity.OperationStepEntity
import kotlinx.coroutines.flow.Flow

@Dao
interface DiagnosticsDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOperation(run: OperationRunEntity)

    @Query(
        """
        UPDATE operation_runs
        SET finished_at_utc_ms = :finishedAtUtcMs,
            duration_ms = :durationMs,
            status = :status,
            summary_code = :summaryCode,
            summary_text = :summaryText,
            checks_run_count = :checksRunCount,
            checks_skipped_count = :checksSkippedCount,
            findings_count = :findingsCount,
            limits_hit_count = :limitsHitCount,
            result_ref_kind = COALESCE(:resultRefKind, result_ref_kind),
            result_ref_id = COALESCE(:resultRefId, result_ref_id),
            logging_completeness = :loggingCompleteness
        WHERE id = :operationId
        """
    )
    suspend fun updateOperationTerminal(
        operationId: String,
        finishedAtUtcMs: Long,
        durationMs: Long,
        status: String,
        summaryCode: String,
        summaryText: String,
        checksRunCount: Int,
        checksSkippedCount: Int,
        findingsCount: Int,
        limitsHitCount: Int,
        resultRefKind: String?,
        resultRefId: String?,
        loggingCompleteness: String
    )

    @Query("SELECT * FROM operation_runs WHERE status IN ('RUNNING', 'PENDING') ORDER BY started_at_utc_ms ASC")
    suspend fun findUnfinishedOperations(): List<OperationRunEntity>

    @Query(
        """
        UPDATE operation_runs
        SET status = 'INTERRUPTED',
            finished_at_utc_ms = :recoveredAtUtcMs,
            summary_code = 'OPERATION_INTERRUPTED',
            summary_text = 'Process ended before completion (exact cause unknown).'
        WHERE id = :operationId AND status IN ('RUNNING', 'PENDING')
        """
    )
    suspend fun markOperationInterrupted(operationId: String, recoveredAtUtcMs: Long): Int

    @Query("SELECT * FROM operation_runs ORDER BY started_at_utc_ms DESC LIMIT :limit")
    fun observeOperations(limit: Int): Flow<List<OperationRunEntity>>

    @Query("SELECT * FROM operation_runs WHERE id = :operationId LIMIT 1")
    fun observeOperationById(operationId: String): Flow<OperationRunEntity?>

    @Query("SELECT * FROM operation_runs WHERE id = :operationId LIMIT 1")
    suspend fun getOperationById(operationId: String): OperationRunEntity?

    @Query(
        """
        SELECT * FROM operation_runs
        WHERE (:sinceUtcMs IS NULL OR started_at_utc_ms >= :sinceUtcMs)
        ORDER BY started_at_utc_ms DESC
        LIMIT :limit
        """
    )
    suspend fun getOperationsSince(sinceUtcMs: Long?, limit: Int): List<OperationRunEntity>

    @Query("SELECT * FROM operation_runs WHERE operation_type = :operationType AND status = 'SUCCESS' ORDER BY started_at_utc_ms DESC LIMIT 1")
    fun observeLastSuccessfulOperation(operationType: String): Flow<OperationRunEntity?>

    @Query("SELECT * FROM operation_runs WHERE status IN ('FAILED', 'INTERRUPTED') ORDER BY started_at_utc_ms DESC LIMIT 1")
    fun observeLastFailedOrInterruptedOperation(): Flow<OperationRunEntity?>

    @Query("SELECT COUNT(*) FROM operation_runs")
    fun observeTotalOperationCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM operation_runs")
    suspend fun countOperations(): Int

    @Query("SELECT COUNT(*) FROM operation_steps")
    suspend fun countSteps(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertStep(step: OperationStepEntity)

    @Query(
        """
        UPDATE operation_steps
        SET status = :status,
            finished_at_utc_ms = :finishedAtUtcMs,
            duration_ms = :durationMs,
            bytes_input = COALESCE(:bytesInput, bytes_input),
            bytes_output = COALESCE(:bytesOutput, bytes_output),
            items_processed = COALESCE(:itemsProcessed, items_processed),
            items_emitted = COALESCE(:itemsEmitted, items_emitted),
            skip_reason_code = COALESCE(:skipReasonCode, skip_reason_code),
            limit_code = COALESCE(:limitCode, limit_code),
            error_code = COALESCE(:errorCode, error_code),
            error_type = COALESCE(:errorType, error_type),
            details_json = COALESCE(:detailsJson, details_json)
        WHERE id = :stepId
        """
    )
    suspend fun updateStepTerminal(
        stepId: String,
        status: String,
        finishedAtUtcMs: Long,
        durationMs: Long,
        bytesInput: Long?,
        bytesOutput: Long?,
        itemsProcessed: Int?,
        itemsEmitted: Int?,
        skipReasonCode: String?,
        limitCode: String?,
        errorCode: String?,
        errorType: String?,
        detailsJson: String?
    )

    @Query("SELECT COALESCE(MAX(sequence_no), 0) FROM operation_steps WHERE operation_id = :operationId")
    suspend fun getMaxSequenceNo(operationId: String): Int

    @Query("SELECT * FROM operation_steps WHERE operation_id = :operationId ORDER BY sequence_no ASC")
    fun observeStepsForOperation(operationId: String): Flow<List<OperationStepEntity>>

    @Query("SELECT * FROM operation_steps WHERE operation_id = :operationId ORDER BY sequence_no ASC")
    suspend fun getStepsForOperation(operationId: String): List<OperationStepEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertLog(log: DiagnosticLogEntity)

    @Query("SELECT * FROM diagnostic_logs WHERE id = :id LIMIT 1")
    suspend fun findLogById(id: String): DiagnosticLogEntity?

    @Query("DELETE FROM diagnostic_logs WHERE id = :id")
    suspend fun deleteLogById(id: String): Int

    @Query(
        """
        SELECT * FROM diagnostic_logs
        WHERE (:includeDebug = 1 OR level != 'DEBUG')
          AND (:sinceUtcMs IS NULL OR at_utc_ms >= :sinceUtcMs)
          AND (:component IS NULL OR component LIKE :component || '%')
        ORDER BY at_utc_ms DESC
        LIMIT :limit OFFSET :offset
        """
    )
    fun observeLogsPaged(
        includeDebug: Boolean,
        sinceUtcMs: Long?,
        component: String?,
        limit: Int,
        offset: Int
    ): Flow<List<DiagnosticLogEntity>>

    @Query("SELECT * FROM diagnostic_logs WHERE operation_id = :operationId ORDER BY at_utc_ms ASC")
    fun observeLogsForOperation(operationId: String): Flow<List<DiagnosticLogEntity>>

    @Query("SELECT * FROM diagnostic_logs WHERE operation_id = :operationId ORDER BY at_utc_ms ASC")
    suspend fun getLogsForOperation(operationId: String): List<DiagnosticLogEntity>

    @Query(
        """
        SELECT * FROM diagnostic_logs
        WHERE (:includeDebug = 1 OR level != 'DEBUG')
          AND (:sinceUtcMs IS NULL OR at_utc_ms >= :sinceUtcMs)
        ORDER BY at_utc_ms DESC
        LIMIT :limit
        """
    )
    suspend fun getLogsSince(includeDebug: Boolean, sinceUtcMs: Long?, limit: Int): List<DiagnosticLogEntity>

    @Query("SELECT COUNT(*) FROM diagnostic_logs WHERE level IN ('WARN', 'ERROR') AND at_utc_ms >= :sinceUtcMs")
    fun observeRecentWarningOrErrorCount(sinceUtcMs: Long): Flow<Int>

    @Query("SELECT COUNT(*) FROM diagnostic_logs")
    suspend fun countLogs(): Int

    // Retention queries — never delete active RUNNING/PENDING runs or case-pinned subject runs
    @Query(
        """
        SELECT COUNT(*) FROM operation_runs
        WHERE status NOT IN ('RUNNING', 'PENDING')
          AND started_at_utc_ms < :cutoffUtcMs
          AND NOT EXISTS (
              SELECT 1 FROM case_items ci
              WHERE ci.item_kind = operation_runs.result_ref_kind
                AND ci.item_id = operation_runs.result_ref_id
          )
        """
    )
    suspend fun countPrunableOperations(cutoffUtcMs: Long): Int

    @Query(
        """
        DELETE FROM operation_runs
        WHERE status NOT IN ('RUNNING', 'PENDING')
          AND started_at_utc_ms < :cutoffUtcMs
          AND NOT EXISTS (
              SELECT 1 FROM case_items ci
              WHERE ci.item_kind = operation_runs.result_ref_kind
                AND ci.item_id = operation_runs.result_ref_id
          )
        """
    )
    suspend fun deletePrunableOperationsBefore(cutoffUtcMs: Long): Int

    @Query(
        """
        DELETE FROM operation_runs
        WHERE id IN (
            SELECT id FROM operation_runs
            WHERE status NOT IN ('RUNNING', 'PENDING')
              AND NOT EXISTS (
                  SELECT 1 FROM case_items ci
                  WHERE ci.item_kind = operation_runs.result_ref_kind
                    AND ci.item_id = operation_runs.result_ref_id
              )
            ORDER BY started_at_utc_ms DESC
            LIMIT -1 OFFSET :keepMax
        )
        """
    )
    suspend fun trimExcessOperations(keepMax: Int): Int

    @Query("SELECT COUNT(*) FROM diagnostic_logs WHERE level IN ('DEBUG', 'INFO') AND at_utc_ms < :cutoffUtcMs")
    suspend fun countPrunableInfoLogs(cutoffUtcMs: Long): Int

    @Query("DELETE FROM diagnostic_logs WHERE level IN ('DEBUG', 'INFO') AND at_utc_ms < :cutoffUtcMs")
    suspend fun deleteInfoLogsBefore(cutoffUtcMs: Long): Int

    @Query("SELECT COUNT(*) FROM diagnostic_logs WHERE level IN ('WARN', 'ERROR') AND at_utc_ms < :cutoffUtcMs")
    suspend fun countPrunableWarnErrorLogs(cutoffUtcMs: Long): Int

    @Query("DELETE FROM diagnostic_logs WHERE level IN ('WARN', 'ERROR') AND at_utc_ms < :cutoffUtcMs")
    suspend fun deleteWarnErrorLogsBefore(cutoffUtcMs: Long): Int

    @Query(
        """
        DELETE FROM diagnostic_logs
        WHERE id IN (
            SELECT id FROM diagnostic_logs
            ORDER BY at_utc_ms DESC
            LIMIT -1 OFFSET :keepMax
        )
        """
    )
    suspend fun trimExcessLogs(keepMax: Int): Int

    @Query("SELECT COUNT(*) FROM case_items")
    suspend fun countPinnedCaseItems(): Int
}

@Dao
interface AuditLogDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insert(entity: AuditLogEntity): Long

    @Query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 1")
    suspend fun getLatest(): AuditLogEntity?

    @Query("SELECT * FROM audit_log ORDER BY id ASC")
    suspend fun getAllAscending(): List<AuditLogEntity>

    @Query("SELECT * FROM audit_log ORDER BY id DESC LIMIT :limit")
    fun observeRecent(limit: Int): Flow<List<AuditLogEntity>>

    @Query("SELECT COUNT(*) FROM audit_log")
    suspend fun countAll(): Int

    @Query("SELECT COUNT(*) FROM audit_log WHERE at_utc_ms < :cutoffUtcMs")
    suspend fun countBefore(cutoffUtcMs: Long): Int

    @Query("SELECT COUNT(*) FROM audit_log WHERE at_utc_ms >= :cutoffUtcMs")
    suspend fun countAtOrAfter(cutoffUtcMs: Long): Int

    @Query("DELETE FROM audit_log WHERE at_utc_ms < :cutoffUtcMs")
    suspend fun deleteBefore(cutoffUtcMs: Long): Int
}
