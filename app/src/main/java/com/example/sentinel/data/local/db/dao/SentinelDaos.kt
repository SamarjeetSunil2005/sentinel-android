package com.example.sentinel.data.local.db.dao

import androidx.room.Dao
import androidx.room.Embedded
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Relation
import androidx.room.Transaction
import androidx.room.Update
import com.example.sentinel.data.local.db.entity.CaseEntity
import com.example.sentinel.data.local.db.entity.CaseItemEntity
import com.example.sentinel.data.local.db.entity.CaseNoteEntity
import com.example.sentinel.data.local.db.entity.EventEvidenceEntity
import com.example.sentinel.data.local.db.entity.FileAnalysisEntity
import com.example.sentinel.data.local.db.entity.FileSampleEntity
import com.example.sentinel.data.local.db.entity.FindingEntity
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.local.db.entity.IndicatorOccurrenceEntity
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import kotlinx.coroutines.flow.Flow

data class FileAnalysisWithSample(
    @Embedded val analysis: FileAnalysisEntity,
    @Relation(
        parentColumn = "sample_id",
        entityColumn = "id"
    )
    val sample: FileSampleEntity
)

@Dao
interface FileSleuthDao {
    @Query("SELECT * FROM file_samples WHERE sha256 = :sha256 LIMIT 1")
    suspend fun findSampleBySha256(sha256: String): FileSampleEntity?

    @Query("SELECT stored_path FROM file_samples WHERE id = :sampleId LIMIT 1")
    suspend fun getSampleStoredPath(sampleId: String): String?

    @Query("SELECT sha256 FROM file_samples WHERE id = :sampleId LIMIT 1")
    suspend fun getSampleSha256(sampleId: String): String?

    @Query("UPDATE file_samples SET stored_path = NULL, stored_until_utc_ms = NULL WHERE id = :sampleId")
    suspend fun clearStoredPath(sampleId: String)

    @Query("SELECT id FROM file_analyses WHERE sample_id = :sampleId")
    suspend fun getAnalysisIdsForSample(sampleId: String): List<String>

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertSample(sample: FileSampleEntity)

    @Update
    suspend fun updateSample(sample: FileSampleEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAnalysis(analysis: FileAnalysisEntity)

    @Transaction
    @Query("SELECT * FROM file_analyses ORDER BY started_at_utc_ms DESC LIMIT :limit")
    fun observeRecentAnalyses(limit: Int): Flow<List<FileAnalysisWithSample>>

    @Transaction
    @Query("SELECT * FROM file_analyses WHERE id = :analysisId LIMIT 1")
    fun observeAnalysisById(analysisId: String): Flow<FileAnalysisWithSample?>

    @Query("SELECT COUNT(*) FROM file_samples")
    fun observeSampleCount(): Flow<Int>

    @Query(
        """
        SELECT COALESCE(completed_at_utc_ms, started_at_utc_ms)
        FROM file_analyses
        WHERE COALESCE(completed_at_utc_ms, started_at_utc_ms) >= :sinceUtcMs
          AND COALESCE(completed_at_utc_ms, started_at_utc_ms) < :untilExclusiveUtcMs
        """
    )
    fun observeAnalysisTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>>

    @Query(
        """
        SELECT * FROM file_samples
        WHERE pinned = 0
          AND stored_path IS NOT NULL
          AND stored_until_utc_ms IS NOT NULL
          AND stored_until_utc_ms < :nowUtcMs
          AND id NOT IN (SELECT item_id FROM case_items WHERE item_kind IN ('FILE_SAMPLE', 'FILE_ANALYSIS'))
        """
    )
    suspend fun findExpiredUnpinnedSamples(nowUtcMs: Long): List<FileSampleEntity>

    @Query(
        """
        UPDATE file_samples
        SET pinned = 1
        WHERE id = (SELECT sample_id FROM file_analyses WHERE id = :analysisId LIMIT 1)
        """
    )
    suspend fun pinSampleForAnalysis(analysisId: String)

    @Query("DELETE FROM file_samples WHERE id = :sampleId")
    suspend fun deleteSampleById(sampleId: String)
}

@Dao
interface FindingDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAll(findings: List<FindingEntity>)

    @Query("SELECT * FROM findings WHERE subject_kind = :subjectKind AND subject_id = :subjectId ORDER BY created_at_utc_ms ASC")
    suspend fun findBySubject(subjectKind: String, subjectId: String): List<FindingEntity>

    @Query("SELECT * FROM findings WHERE subject_kind = 'FILE_ANALYSIS' AND subject_id IN (:analysisIds)")
    fun observeByAnalysisIds(analysisIds: List<String>): Flow<List<FindingEntity>>

    @Query("DELETE FROM findings WHERE subject_kind = :subjectKind AND subject_id IN (:subjectIds)")
    suspend fun deleteBySubjects(subjectKind: String, subjectIds: List<String>)
}

@Dao
interface IndicatorDao {
    @Query("SELECT * FROM indicators WHERE type = :type AND value_norm = :valueNorm LIMIT 1")
    suspend fun findByTypeAndValue(type: String, valueNorm: String): IndicatorEntity?

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIndicator(indicator: IndicatorEntity): Long

    @Query("UPDATE indicators SET last_seen_utc_ms = :seenAtUtcMs WHERE id = :id")
    suspend fun touchLastSeen(id: Long, seenAtUtcMs: Long)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertOccurrence(occurrence: IndicatorOccurrenceEntity): Long

    @Query("DELETE FROM indicator_occurrences WHERE subject_kind = :subjectKind AND subject_id IN (:subjectIds)")
    suspend fun deleteOccurrencesBySubjects(subjectKind: String, subjectIds: List<String>)
}

@Dao
interface SecurityEventDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertEvent(event: SecurityEventEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertEventEvidence(evidence: EventEvidenceEntity)

    @Query("SELECT * FROM security_events ORDER BY occurred_at_utc_ms DESC LIMIT :limit")
    fun observeRecentEvents(limit: Int): Flow<List<SecurityEventEntity>>

    @Query("SELECT COUNT(*) FROM security_events WHERE alert_state = 'OPEN'")
    fun observeOpenAlertCount(): Flow<Int>

    @Query("SELECT * FROM security_events WHERE alert_state = 'OPEN' ORDER BY occurred_at_utc_ms DESC")
    fun observeOpenAlerts(): Flow<List<SecurityEventEntity>>

    @Query(
        """
        SELECT occurred_at_utc_ms
        FROM security_events
        WHERE alert_state != 'NONE'
          AND occurred_at_utc_ms >= :sinceUtcMs
          AND occurred_at_utc_ms < :untilExclusiveUtcMs
        """
    )
    fun observeAlertTimestampsInRange(
        sinceUtcMs: Long,
        untilExclusiveUtcMs: Long
    ): Flow<List<Long>>

    @Query("UPDATE security_events SET alert_state = :state, alert_updated_at_utc_ms = :updatedAtUtcMs WHERE id = :eventId")
    suspend fun updateAlertState(eventId: String, state: String, updatedAtUtcMs: Long)

    @Query("DELETE FROM security_events WHERE entity_kind = 'FILE_SHA256' AND entity_ref = :sha256")
    suspend fun deleteEventsForFileSha256(sha256: String)

    @Query("DELETE FROM security_events WHERE entity_kind = :entityKind AND entity_ref = :entityRef")
    suspend fun deleteEventsForEntity(entityKind: String, entityRef: String)

    @Query("SELECT * FROM security_events WHERE dedupe_key = :dedupeKey ORDER BY occurred_at_utc_ms DESC LIMIT 1")
    suspend fun findByDedupeKey(dedupeKey: String): SecurityEventEntity?

    @Query("UPDATE security_events SET occurrence_count = occurrence_count + 1, last_occurred_at_utc_ms = :lastOccurredAtUtcMs WHERE id = :eventId")
    suspend fun incrementOccurrence(eventId: String, lastOccurredAtUtcMs: Long)

    @Query("UPDATE security_events SET alert_state = 'RESOLVED', alert_updated_at_utc_ms = :updatedAtUtcMs WHERE source_module = 'DEVICE' AND alert_state = 'OPEN' AND id != :exceptEventId")
    suspend fun resolvePriorDeviceAlerts(exceptEventId: String, updatedAtUtcMs: Long)
}

@Dao
interface CaseDao {
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertCase(entity: CaseEntity)

    @Update
    suspend fun updateCase(entity: CaseEntity)

    @Query("SELECT * FROM cases ORDER BY updated_at_utc_ms DESC")
    fun observeCases(): Flow<List<CaseEntity>>

    @Query("SELECT * FROM cases WHERE id = :caseId LIMIT 1")
    fun observeCaseById(caseId: String): Flow<CaseEntity?>

    @Query("SELECT * FROM cases WHERE id = :caseId LIMIT 1")
    suspend fun getCaseById(caseId: String): CaseEntity?

    @Query("SELECT COUNT(*) FROM cases WHERE status IN ('OPEN', 'IN_PROGRESS')")
    fun observeOpenCaseCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM case_items WHERE case_id = :caseId")
    suspend fun countItemsForCase(caseId: String): Int

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertCaseItem(item: CaseItemEntity): Long

    @Query("SELECT * FROM case_items WHERE case_id = :caseId ORDER BY added_at_utc_ms ASC, id ASC")
    fun observeItemsForCase(caseId: String): Flow<List<CaseItemEntity>>

    @Query("SELECT * FROM case_items WHERE case_id = :caseId ORDER BY added_at_utc_ms ASC, id ASC")
    suspend fun getItemsForCase(caseId: String): List<CaseItemEntity>

    @Query("DELETE FROM case_items WHERE id = :caseItemId AND case_id = :caseId")
    suspend fun deleteCaseItemById(caseId: String, caseItemId: Long): Int

    // Append-only investigator notes: no @Update or @Delete on case_notes
    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertCaseNote(note: CaseNoteEntity): Long

    @Query("SELECT * FROM case_notes WHERE case_id = :caseId ORDER BY created_at_utc_ms ASC, id ASC")
    fun observeNotesForCase(caseId: String): Flow<List<CaseNoteEntity>>

    @Query("SELECT * FROM case_notes WHERE case_id = :caseId ORDER BY created_at_utc_ms ASC, id ASC")
    suspend fun getNotesForCase(caseId: String): List<CaseNoteEntity>

    @Query("UPDATE cases SET updated_at_utc_ms = :updatedAtUtcMs WHERE id = :caseId")
    suspend fun touchCaseUpdatedAt(caseId: String, updatedAtUtcMs: Long)

    @Query("DELETE FROM cases WHERE id = :caseId")
    suspend fun deleteCaseById(caseId: String): Int

    // Live-record presence checks for truthful snapshot vs live-record display
    @Query("SELECT COUNT(*) FROM file_analyses WHERE id = :id")
    suspend fun countFileAnalysisById(id: String): Int

    @Query("SELECT COUNT(*) FROM url_scans WHERE id = :id")
    suspend fun countUrlScanById(id: String): Int

    @Query("SELECT COUNT(*) FROM device_audits WHERE id = :id")
    suspend fun countDeviceAuditById(id: String): Int

    @Query("SELECT COUNT(*) FROM dns_observations WHERE id = :id")
    suspend fun countDnsObservationById(id: String): Int

    @Query("SELECT COUNT(*) FROM security_events WHERE id = :id")
    suspend fun countSecurityEventById(id: String): Int
}
