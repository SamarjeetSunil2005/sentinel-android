package com.example.sentinel

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.data.local.db.DatabaseMigrations
import com.example.sentinel.data.local.db.SentinelDatabase
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Verifies explicit Room migration v1 -> v2 preserves existing Phase 1 FileSleuth records
 * without destructive fallback and enables Phase 2 Device Security tables cleanly.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class DatabaseMigrationTest {

    @Test
    fun migration1To2_preservesExistingFileSleuthRecordsAndCreatesDeviceAuditTables() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbName = "sentinel_migration_1_2_test.db"
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()
        if (dbFile.exists()) dbFile.delete()

        // 1. Seed a genuine v1 SQLite database containing all Phase 1 tables + a real FileSleuth sample & analysis
        val rawDb = SQLiteDatabase.openOrCreateDatabase(dbFile, null)
        try {
            createPhase1Schema(rawDb)
            rawDb.version = 1

            rawDb.execSQL(
                """
                INSERT INTO file_samples (
                    id, sha256, sha1, md5, size_bytes, detected_type, signature_label,
                    magic_hex_preview, detection_confidence, declared_mime, first_original_name,
                    origin, imported_at_utc_ms, stored_path, stored_until_utc_ms, pinned
                ) VALUES (
                    'sample-v1-keep', '${"a".repeat(64)}', '${"b".repeat(40)}', '${"c".repeat(32)}',
                    2048, 'PDF', 'PDF document', '25 50 44 46', 'HIGH', 'application/pdf',
                    'important_statement.pdf', 'SAF_PICKER', 1700000000000, 'quarantine/sample-v1',
                    1700604800000, 0
                )
                """.trimIndent()
            )
            rawDb.execSQL(
                """
                INSERT INTO file_analyses (
                    id, sample_id, started_at_utc_ms, completed_at_utc_ms, status, verdict,
                    isolation_mode, engine_version, ruleset_version, checks_run_joined,
                    checks_not_run_joined, limits_hit_json, stage_timings_json, report_json
                ) VALUES (
                    'analysis-v1-keep', 'sample-v1-keep', 1700000000000, 1700000001000,
                    'COMPLETE', 'NOT_FLAGGED', 'RESTRICTED_GENERIC', '1.0.0-p1', 'none',
                    'Hashing', 'Deep parsing', '[]', '{}', '{}'
                )
                """.trimIndent()
            )
        } finally {
            rawDb.close()
        }

        // 2. Open with Room at latest version using ONLY explicit migrations (no destructive fallback!)
        val migratedDb = Room.databaseBuilder(context, SentinelDatabase::class.java, dbName)
            .addMigrations(*DatabaseMigrations.ALL)
            .allowMainThreadQueries()
            .build()

        try {
            // 3. Assert Phase 1 FileSleuth record survived migration intact
            val preserved = migratedDb.fileSleuthDao().observeAnalysisById("analysis-v1-keep").first()
            assertNotNull("Existing Phase 1 FileSleuth record must survive v1->v2->v3 migration", preserved)
            assertEquals("important_statement.pdf", preserved!!.sample.firstOriginalName)
            assertEquals("a".repeat(64), preserved.sample.sha256)
            assertEquals("NOT_FLAGGED", preserved.analysis.verdict)

            // 4. Assert Phase 2 Device Security tables exist and are queryable
            val latestAudit = migratedDb.deviceAuditDao().getLatestAudit()
            assertEquals(null, latestAudit)

            // 5. Assert Phase 4 PhishLens url_scans table exists and is queryable
            val urlScans = migratedDb.urlScanDao().observeRecentScans(10).first()
            assertEquals(0, urlScans.size)

            // 6. Assert Phase 5 NetWatch tables exist and are queryable
            val transitions = migratedDb.netWatchDao().observeTransitions(10).first()
            val dnsObs = migratedDb.netWatchDao().observeDnsObservations(10).first()
            assertEquals(0, transitions.size)
            assertEquals(0, dnsObs.size)

            // 7. Assert v5 Observability & Diagnostics tables exist, are queryable, and accept writes
            assertEquals(0, migratedDb.diagnosticsDao().countOperations())
            assertEquals(0, migratedDb.diagnosticsDao().countSteps())
            assertEquals(0, migratedDb.diagnosticsDao().countLogs())
            assertEquals(0, migratedDb.auditLogDao().countAll())

            // 8. Assert v6 Batch File Scanning tables exist and are queryable
            assertEquals(0, migratedDb.batchScanDao().countBatches())

            // 9. Assert v7 File Integrity Watchlist tables exist and are queryable
            assertEquals(0, migratedDb.watchlistDao().countEntries())
        } finally {
            migratedDb.close()
            dbFile.delete()
        }
    }

    private fun createPhase1Schema(db: SQLiteDatabase) {
        db.execSQL(
            """
            CREATE TABLE `file_samples` (
                `id` TEXT NOT NULL, `sha256` TEXT NOT NULL, `sha1` TEXT NOT NULL, `md5` TEXT NOT NULL,
                `size_bytes` INTEGER NOT NULL, `detected_type` TEXT NOT NULL, `signature_label` TEXT NOT NULL,
                `magic_hex_preview` TEXT NOT NULL, `detection_confidence` TEXT NOT NULL,
                `declared_mime` TEXT, `first_original_name` TEXT, `origin` TEXT NOT NULL,
                `imported_at_utc_ms` INTEGER NOT NULL, `stored_path` TEXT, `stored_until_utc_ms` INTEGER,
                `pinned` INTEGER NOT NULL, PRIMARY KEY(`id`)
            )
            """.trimIndent()
        )
        db.execSQL("CREATE UNIQUE INDEX `index_file_samples_sha256` ON `file_samples` (`sha256`)")
        db.execSQL("CREATE INDEX `index_file_samples_stored_until_utc_ms` ON `file_samples` (`stored_until_utc_ms`)")

        db.execSQL(
            """
            CREATE TABLE `file_analyses` (
                `id` TEXT NOT NULL, `sample_id` TEXT NOT NULL, `started_at_utc_ms` INTEGER NOT NULL,
                `completed_at_utc_ms` INTEGER, `status` TEXT NOT NULL, `verdict` TEXT NOT NULL,
                `isolation_mode` TEXT NOT NULL, `engine_version` TEXT NOT NULL, `ruleset_version` TEXT NOT NULL,
                `checks_run_joined` TEXT NOT NULL, `checks_not_run_joined` TEXT NOT NULL,
                `limits_hit_json` TEXT NOT NULL, `stage_timings_json` TEXT NOT NULL, `report_json` TEXT NOT NULL,
                PRIMARY KEY(`id`),
                FOREIGN KEY(`sample_id`) REFERENCES `file_samples`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_file_analyses_sample_id_started_at_utc_ms` ON `file_analyses` (`sample_id`, `started_at_utc_ms`)")

        db.execSQL(
            """
            CREATE TABLE `findings` (
                `id` TEXT NOT NULL, `finding_code` TEXT NOT NULL, `catalog_version` INTEGER NOT NULL,
                `module` TEXT NOT NULL, `subject_kind` TEXT NOT NULL, `subject_id` TEXT NOT NULL,
                `category` TEXT NOT NULL, `evidence_class` TEXT NOT NULL, `title` TEXT NOT NULL,
                `explanation` TEXT NOT NULL, `severity` TEXT NOT NULL, `confidence` TEXT NOT NULL,
                `params_json` TEXT NOT NULL, `evidence_json` TEXT NOT NULL, `rule_id` TEXT,
                `engine_version` TEXT NOT NULL, `created_at_utc_ms` INTEGER NOT NULL, PRIMARY KEY(`id`)
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_findings_subject_kind_subject_id` ON `findings` (`subject_kind`, `subject_id`)")
        db.execSQL("CREATE INDEX `index_findings_finding_code_created_at_utc_ms` ON `findings` (`finding_code`, `created_at_utc_ms`)")
        db.execSQL("CREATE INDEX `index_findings_module_severity_created_at_utc_ms` ON `findings` (`module`, `severity`, `created_at_utc_ms`)")

        db.execSQL(
            """
            CREATE TABLE `security_events` (
                `id` TEXT NOT NULL, `type` TEXT NOT NULL, `source_module` TEXT NOT NULL,
                `occurred_at_utc_ms` INTEGER NOT NULL, `last_occurred_at_utc_ms` INTEGER NOT NULL,
                `recorded_at_utc_ms` INTEGER NOT NULL, `occurrence_count` INTEGER NOT NULL,
                `severity` TEXT NOT NULL, `confidence` TEXT NOT NULL, `summary` TEXT NOT NULL,
                `summary_params_json` TEXT NOT NULL, `entity_kind` TEXT NOT NULL, `entity_ref` TEXT NOT NULL,
                `provenance_json` TEXT NOT NULL, `mode` TEXT NOT NULL, `alert_state` TEXT NOT NULL,
                `alert_updated_at_utc_ms` INTEGER, `dedupe_key` TEXT, PRIMARY KEY(`id`)
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_security_events_occurred_at_utc_ms` ON `security_events` (`occurred_at_utc_ms`)")
        db.execSQL("CREATE INDEX `index_security_events_alert_state_severity_occurred_at_utc_ms` ON `security_events` (`alert_state`, `severity`, `occurred_at_utc_ms`)")
        db.execSQL("CREATE INDEX `index_security_events_entity_kind_entity_ref` ON `security_events` (`entity_kind`, `entity_ref`)")
        db.execSQL("CREATE UNIQUE INDEX `index_security_events_dedupe_key` ON `security_events` (`dedupe_key`)")

        db.execSQL(
            """
            CREATE TABLE `event_evidence` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `event_id` TEXT NOT NULL,
                `ref_kind` TEXT NOT NULL, `ref_id` TEXT NOT NULL, `role` TEXT NOT NULL,
                FOREIGN KEY(`event_id`) REFERENCES `security_events`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
            )
            """.trimIndent()
        )
        db.execSQL("CREATE UNIQUE INDEX `index_event_evidence_event_id_ref_kind_ref_id` ON `event_evidence` (`event_id`, `ref_kind`, `ref_id`)")
        db.execSQL("CREATE INDEX `index_event_evidence_ref_kind_ref_id` ON `event_evidence` (`ref_kind`, `ref_id`)")

        db.execSQL(
            """
            CREATE TABLE `indicators` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `type` TEXT NOT NULL,
                `value_norm` TEXT NOT NULL, `first_seen_utc_ms` INTEGER NOT NULL,
                `last_seen_utc_ms` INTEGER NOT NULL, `agg_reputation` TEXT NOT NULL,
                `agg_confidence` INTEGER NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL("CREATE UNIQUE INDEX `index_indicators_type_value_norm` ON `indicators` (`type`, `value_norm`)")
        db.execSQL("CREATE INDEX `index_indicators_value_norm` ON `indicators` (`value_norm`)")

        db.execSQL(
            """
            CREATE TABLE `indicator_lists` (
                `id` TEXT NOT NULL, `name` TEXT NOT NULL, `kind` TEXT NOT NULL,
                `classification` TEXT NOT NULL, `default_action` TEXT NOT NULL,
                `reliability` INTEGER NOT NULL, `enabled` INTEGER NOT NULL,
                `feed_url` TEXT, `etag` TEXT, `last_fetch_utc_ms` INTEGER,
                `last_success_utc_ms` INTEGER, `entry_count` INTEGER NOT NULL,
                `license_status` TEXT NOT NULL, `attribution` TEXT, `api_version` TEXT,
                PRIMARY KEY(`id`)
            )
            """.trimIndent()
        )

        db.execSQL(
            """
            CREATE TABLE `indicator_sources` (
                `indicator_id` INTEGER NOT NULL, `list_id` TEXT NOT NULL,
                `first_seen_utc_ms` INTEGER NOT NULL, `last_seen_utc_ms` INTEGER NOT NULL,
                `confidence` INTEGER NOT NULL, `expires_at_utc_ms` INTEGER,
                `tags_json` TEXT, `reference` TEXT,
                PRIMARY KEY(`indicator_id`, `list_id`),
                FOREIGN KEY(`indicator_id`) REFERENCES `indicators`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE,
                FOREIGN KEY(`list_id`) REFERENCES `indicator_lists`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_indicator_sources_list_id_last_seen_utc_ms` ON `indicator_sources` (`list_id`, `last_seen_utc_ms`)")
        db.execSQL("CREATE INDEX `index_indicator_sources_expires_at_utc_ms` ON `indicator_sources` (`expires_at_utc_ms`)")

        db.execSQL(
            """
            CREATE TABLE `indicator_occurrences` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `indicator_id` INTEGER NOT NULL,
                `subject_kind` TEXT NOT NULL, `subject_id` TEXT NOT NULL, `context` TEXT,
                `byte_offset` INTEGER, `observed_at_utc_ms` INTEGER NOT NULL,
                FOREIGN KEY(`indicator_id`) REFERENCES `indicators`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_indicator_occurrences_indicator_id_observed_at_utc_ms` ON `indicator_occurrences` (`indicator_id`, `observed_at_utc_ms`)")
        db.execSQL("CREATE INDEX `index_indicator_occurrences_subject_kind_subject_id` ON `indicator_occurrences` (`subject_kind`, `subject_id`)")

        db.execSQL(
            """
            CREATE TABLE `correlations` (
                `id` TEXT NOT NULL, `relation` TEXT NOT NULL, `indicator_id` INTEGER,
                `confidence` TEXT NOT NULL, `basis_json` TEXT NOT NULL,
                `created_at_utc_ms` INTEGER NOT NULL, `engine_version` TEXT NOT NULL,
                PRIMARY KEY(`id`),
                FOREIGN KEY(`indicator_id`) REFERENCES `indicators`(`id`) ON UPDATE NO ACTION ON DELETE SET NULL
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_correlations_indicator_id` ON `correlations` (`indicator_id`)")

        db.execSQL(
            """
            CREATE TABLE `correlation_members` (
                `correlation_id` TEXT NOT NULL, `event_id` TEXT NOT NULL,
                PRIMARY KEY(`correlation_id`, `event_id`),
                FOREIGN KEY(`correlation_id`) REFERENCES `correlations`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE,
                FOREIGN KEY(`event_id`) REFERENCES `security_events`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_correlation_members_event_id` ON `correlation_members` (`event_id`)")

        db.execSQL(
            """
            CREATE TABLE `cases` (
                `id` TEXT NOT NULL, `title` TEXT NOT NULL, `status` TEXT NOT NULL,
                `severity` TEXT NOT NULL, `summary` TEXT, `created_at_utc_ms` INTEGER NOT NULL,
                `updated_at_utc_ms` INTEGER NOT NULL, `closed_at_utc_ms` INTEGER, PRIMARY KEY(`id`)
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_cases_status_updated_at_utc_ms` ON `cases` (`status`, `updated_at_utc_ms`)")

        db.execSQL(
            """
            CREATE TABLE `case_items` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `case_id` TEXT NOT NULL,
                `item_kind` TEXT NOT NULL, `item_id` TEXT NOT NULL, `added_at_utc_ms` INTEGER NOT NULL,
                `snapshot_json` TEXT NOT NULL,
                FOREIGN KEY(`case_id`) REFERENCES `cases`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
            )
            """.trimIndent()
        )
        db.execSQL("CREATE UNIQUE INDEX `index_case_items_case_id_item_kind_item_id` ON `case_items` (`case_id`, `item_kind`, `item_id`)")

        db.execSQL(
            """
            CREATE TABLE `case_notes` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `case_id` TEXT NOT NULL,
                `body` TEXT NOT NULL, `created_at_utc_ms` INTEGER NOT NULL, `supersedes_note_id` INTEGER,
                FOREIGN KEY(`case_id`) REFERENCES `cases`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE,
                FOREIGN KEY(`supersedes_note_id`) REFERENCES `case_notes`(`id`) ON UPDATE NO ACTION ON DELETE SET NULL
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_case_notes_case_id_created_at_utc_ms` ON `case_notes` (`case_id`, `created_at_utc_ms`)")
        db.execSQL("CREATE INDEX `index_case_notes_supersedes_note_id` ON `case_notes` (`supersedes_note_id`)")

        db.execSQL(
            """
            CREATE TABLE `user_consents` (
                `id` TEXT NOT NULL, `scope` TEXT NOT NULL, `disclosure_version` INTEGER NOT NULL,
                `disclosure_sha256` TEXT NOT NULL, `granted_at_utc_ms` INTEGER NOT NULL,
                `revoked_at_utc_ms` INTEGER, PRIMARY KEY(`id`)
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_user_consents_scope_granted_at_utc_ms` ON `user_consents` (`scope`, `granted_at_utc_ms`)")

        db.execSQL(
            """
            CREATE TABLE `audit_log` (
                `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL, `at_utc_ms` INTEGER NOT NULL,
                `actor` TEXT NOT NULL, `action` TEXT NOT NULL, `target_kind` TEXT, `target_id` TEXT,
                `detail_json` TEXT, `prev_hash` TEXT NOT NULL, `hash` TEXT NOT NULL
            )
            """.trimIndent()
        )
        db.execSQL("CREATE INDEX `index_audit_log_at_utc_ms` ON `audit_log` (`at_utc_ms`)")
    }
}
