package com.example.sentinel.data.local.db

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import com.example.sentinel.data.local.db.dao.AuditLogDao
import com.example.sentinel.data.local.db.dao.BatchScanDao
import com.example.sentinel.data.local.db.dao.CaseDao
import com.example.sentinel.data.local.db.dao.DeviceAuditDao
import com.example.sentinel.data.local.db.dao.DiagnosticsDao
import com.example.sentinel.data.local.db.dao.FileSleuthDao
import com.example.sentinel.data.local.db.dao.FindingDao
import com.example.sentinel.data.local.db.dao.IndicatorDao
import com.example.sentinel.data.local.db.dao.NetWatchDao
import com.example.sentinel.data.local.db.dao.SecurityEventDao
import com.example.sentinel.data.local.db.dao.UrlScanDao
import com.example.sentinel.data.local.db.dao.WatchlistDao
import com.example.sentinel.data.local.db.entity.AppPermissionEntity
import com.example.sentinel.data.local.db.entity.AppSnapshotEntity
import com.example.sentinel.data.local.db.entity.AuditLogEntity
import com.example.sentinel.data.local.db.entity.CaseEntity
import com.example.sentinel.data.local.db.entity.CaseItemEntity
import com.example.sentinel.data.local.db.entity.CaseNoteEntity
import com.example.sentinel.data.local.db.entity.CorrelationEntity
import com.example.sentinel.data.local.db.entity.CorrelationMemberEntity
import com.example.sentinel.data.local.db.entity.DeviceAuditEntity
import com.example.sentinel.data.local.db.entity.DiagnosticLogEntity
import com.example.sentinel.data.local.db.entity.DnsDomainStatEntity
import com.example.sentinel.data.local.db.entity.DnsObservationEntity
import com.example.sentinel.data.local.db.entity.EventEvidenceEntity
import com.example.sentinel.data.local.db.entity.FileAnalysisEntity
import com.example.sentinel.data.local.db.entity.FileSampleEntity
import com.example.sentinel.data.local.db.entity.FindingEntity
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.local.db.entity.IndicatorListEntity
import com.example.sentinel.data.local.db.entity.IndicatorOccurrenceEntity
import com.example.sentinel.data.local.db.entity.IndicatorSourceEntity
import com.example.sentinel.data.local.db.entity.MonitorSessionEntity
import com.example.sentinel.data.local.db.entity.NetworkTransitionEntity
import com.example.sentinel.data.local.db.entity.OperationRunEntity
import com.example.sentinel.data.local.db.entity.OperationStepEntity
import com.example.sentinel.data.local.db.entity.ScanBatchEntity
import com.example.sentinel.data.local.db.entity.ScanBatchItemEntity
import com.example.sentinel.data.local.db.entity.SecurityEventEntity
import com.example.sentinel.data.local.db.entity.UrlScanEntity
import com.example.sentinel.data.local.db.entity.UserConsentEntity
import com.example.sentinel.data.local.db.entity.WatchlistEntryEntity
import com.example.sentinel.data.local.db.entity.WatchlistVerificationEntity

@Database(
    entities = [
        FileSampleEntity::class,
        FileAnalysisEntity::class,
        FindingEntity::class,
        SecurityEventEntity::class,
        EventEvidenceEntity::class,
        IndicatorEntity::class,
        IndicatorListEntity::class,
        IndicatorSourceEntity::class,
        IndicatorOccurrenceEntity::class,
        CorrelationEntity::class,
        CorrelationMemberEntity::class,
        CaseEntity::class,
        CaseItemEntity::class,
        CaseNoteEntity::class,
        UserConsentEntity::class,
        AuditLogEntity::class,
        DeviceAuditEntity::class,
        AppSnapshotEntity::class,
        AppPermissionEntity::class,
        UrlScanEntity::class,
        MonitorSessionEntity::class,
        NetworkTransitionEntity::class,
        DnsObservationEntity::class,
        DnsDomainStatEntity::class,
        OperationRunEntity::class,
        OperationStepEntity::class,
        DiagnosticLogEntity::class,
        ScanBatchEntity::class,
        ScanBatchItemEntity::class,
        WatchlistEntryEntity::class,
        WatchlistVerificationEntity::class
    ],
    version = 7,
    exportSchema = false
)
abstract class SentinelDatabase : RoomDatabase() {
    abstract fun fileSleuthDao(): FileSleuthDao
    abstract fun findingDao(): FindingDao
    abstract fun indicatorDao(): IndicatorDao
    abstract fun securityEventDao(): SecurityEventDao
    abstract fun caseDao(): CaseDao
    abstract fun deviceAuditDao(): DeviceAuditDao
    abstract fun urlScanDao(): UrlScanDao
    abstract fun netWatchDao(): NetWatchDao
    abstract fun diagnosticsDao(): DiagnosticsDao
    abstract fun auditLogDao(): AuditLogDao
    abstract fun batchScanDao(): BatchScanDao
    abstract fun watchlistDao(): WatchlistDao

    companion object {
        const val DATABASE_NAME = "sentinel.db"

        /**
         * Explicit Room migration registry.
         * Never use fallbackToDestructiveMigration() in release builds (DATABASE_SCHEMA.md §1).
         */
        val ALL_MIGRATIONS: Array<Migration> = DatabaseMigrations.ALL

        fun create(context: Context): SentinelDatabase {
            return Room.databaseBuilder(
                context.applicationContext,
                SentinelDatabase::class.java,
                DATABASE_NAME
            )
                .addMigrations(*ALL_MIGRATIONS)
                .build()
        }
    }
}
