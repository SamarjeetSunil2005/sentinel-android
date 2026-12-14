package com.example.sentinel.data.local.db.dao

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.example.sentinel.data.local.db.entity.DnsDomainStatEntity
import com.example.sentinel.data.local.db.entity.DnsObservationEntity
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.local.db.entity.IndicatorListEntity
import com.example.sentinel.data.local.db.entity.IndicatorSourceEntity
import com.example.sentinel.data.local.db.entity.MonitorSessionEntity
import com.example.sentinel.data.local.db.entity.NetworkTransitionEntity
import kotlinx.coroutines.flow.Flow

data class IndicatorSightingRow(
    @ColumnInfo(name = "indicator_id") val indicatorId: Long,
    @ColumnInfo(name = "type") val type: String,
    @ColumnInfo(name = "value_norm") val valueNorm: String,
    @ColumnInfo(name = "subject_kind") val subjectKind: String,
    @ColumnInfo(name = "subject_id") val subjectId: String,
    @ColumnInfo(name = "observed_at_utc_ms") val observedAtUtcMs: Long,
    @ColumnInfo(name = "context") val context: String?
)

@Dao
interface NetWatchDao {
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertSession(session: MonitorSessionEntity)

    @Query("UPDATE monitor_sessions SET ended_at_utc_ms = :endedAtUtcMs, end_reason = :endReason WHERE id = :sessionId")
    suspend fun endSession(sessionId: String, endedAtUtcMs: Long, endReason: String)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertTransition(transition: NetworkTransitionEntity): Long

    @Query("SELECT * FROM network_transitions ORDER BY occurred_at_utc_ms DESC LIMIT :limit")
    fun observeTransitions(limit: Int): Flow<List<NetworkTransitionEntity>>

    @Query("SELECT * FROM network_transitions ORDER BY occurred_at_utc_ms DESC LIMIT 1")
    suspend fun getLatestTransition(): NetworkTransitionEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertDnsObservation(observation: DnsObservationEntity)

    @Query("SELECT * FROM dns_observations ORDER BY observed_at_utc_ms DESC LIMIT :limit")
    fun observeDnsObservations(limit: Int): Flow<List<DnsObservationEntity>>

    @Query("SELECT * FROM dns_domain_stats WHERE domain_norm = :domainNorm LIMIT 1")
    suspend fun findDomainStat(domainNorm: String): DnsDomainStatEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertDomainStat(stat: DnsDomainStatEntity)

    @Query("SELECT * FROM dns_domain_stats ORDER BY total_count DESC, last_seen_utc_ms DESC LIMIT :limit")
    fun observeTopDomainStats(limit: Int): Flow<List<DnsDomainStatEntity>>

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun ensureIndicatorList(list: IndicatorListEntity)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertIndicatorSource(source: IndicatorSourceEntity)

    @Query("SELECT * FROM indicators WHERE type = 'DOMAIN' AND agg_reputation = 'MALICIOUS' ORDER BY last_seen_utc_ms DESC")
    fun observeMaliciousDomainIndicators(): Flow<List<IndicatorEntity>>

    @Query(
        """
        SELECT i.* FROM indicators i
        WHERE i.type = 'DOMAIN'
          AND i.agg_reputation = 'MALICIOUS'
          AND (
              NOT EXISTS (SELECT 1 FROM indicator_sources s0 WHERE s0.indicator_id = i.id)
              OR EXISTS (
                  SELECT 1 FROM indicator_sources s
                  INNER JOIN indicator_lists l ON l.id = s.list_id
                  WHERE s.indicator_id = i.id
                    AND l.enabled = 1
                    AND (s.expires_at_utc_ms IS NULL OR s.expires_at_utc_ms > :nowUtcMs)
              )
          )
        ORDER BY i.last_seen_utc_ms DESC
        """
    )
    fun observeActiveMaliciousDomainIndicators(nowUtcMs: Long): Flow<List<IndicatorEntity>>

    @Query(
        """
        SELECT i.* FROM indicators i
        WHERE i.type = 'DOMAIN'
          AND i.agg_reputation = 'MALICIOUS'
          AND (
              NOT EXISTS (SELECT 1 FROM indicator_sources s0 WHERE s0.indicator_id = i.id)
              OR EXISTS (
                  SELECT 1 FROM indicator_sources s
                  INNER JOIN indicator_lists l ON l.id = s.list_id
                  WHERE s.indicator_id = i.id
                    AND l.enabled = 1
                    AND (s.expires_at_utc_ms IS NULL OR s.expires_at_utc_ms > :nowUtcMs)
              )
          )
        """
    )
    suspend fun getActiveMaliciousDomainIndicators(nowUtcMs: Long): List<IndicatorEntity>

    @Query("SELECT indicator_id FROM indicator_sources WHERE list_id = :listId")
    suspend fun getIndicatorIdsForList(listId: String): List<Long>

    @Query(
        """
        SELECT MAX(s.confidence) FROM indicator_sources s
        INNER JOIN indicator_lists l ON l.id = s.list_id
        WHERE s.indicator_id = :indicatorId
          AND l.enabled = 1
          AND (s.expires_at_utc_ms IS NULL OR s.expires_at_utc_ms > :nowUtcMs)
        """
    )
    suspend fun getMaxActiveSourceConfidence(indicatorId: Long, nowUtcMs: Long): Int?

    @Query("SELECT COUNT(*) FROM indicator_sources WHERE indicator_id = :indicatorId")
    suspend fun countSourcesForIndicator(indicatorId: Long): Int

    @Query("UPDATE indicators SET agg_reputation = :reputation, agg_confidence = :confidence, last_seen_utc_ms = :seenAtUtcMs WHERE id = :id")
    suspend fun updateIndicatorReputation(id: Long, reputation: String, confidence: Int, seenAtUtcMs: Long)

    @Query("DELETE FROM indicator_sources WHERE indicator_id = :indicatorId AND list_id = :listId")
    suspend fun removeIndicatorFromList(indicatorId: Long, listId: String)

    @Query(
        """
        SELECT i.id AS indicator_id,
               i.type AS type,
               i.value_norm AS value_norm,
               o.subject_kind AS subject_kind,
               o.subject_id AS subject_id,
               o.observed_at_utc_ms AS observed_at_utc_ms,
               o.context AS context
        FROM indicators i
        INNER JOIN indicator_occurrences o ON o.indicator_id = i.id
        ORDER BY o.observed_at_utc_ms DESC
        LIMIT 500
        """
    )
    fun observeAllIndicatorSightings(): Flow<List<IndicatorSightingRow>>
}
