package com.example.sentinel.data.local.db

import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

/**
 * Explicit Room migration registry (DATABASE_SCHEMA.md §1 & §3).
 * Never use fallbackToDestructiveMigration() in production builds.
 */
object DatabaseMigrations {

    /**
     * Phase 2 (v1 -> v2): Adds Device Security tables:
     * - device_audits
     * - app_snapshots (FK -> device_audits ON DELETE CASCADE)
     * - app_permissions (FK -> app_snapshots ON DELETE CASCADE)
     * Preserves all Phase 1 FileSleuth, findings, indicators, events, and case tables intact.
     */
    val MIGRATION_1_2 = object : Migration(1, 2) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `device_audits` (
                    `id` TEXT NOT NULL,
                    `started_at_utc_ms` INTEGER NOT NULL,
                    `completed_at_utc_ms` INTEGER NOT NULL,
                    `completeness` TEXT NOT NULL,
                    `completeness_reason` TEXT NOT NULL,
                    `android_version` TEXT NOT NULL,
                    `api_level` INTEGER NOT NULL,
                    `security_patch` TEXT,
                    `screen_lock_secure` INTEGER,
                    `biometric_status` TEXT NOT NULL,
                    `apps_reviewed_count` INTEGER NOT NULL,
                    `findings_count` INTEGER NOT NULL,
                    `attention_finding_count` INTEGER NOT NULL,
                    `special_access_apps_count` INTEGER NOT NULL,
                    `posture_checks_json` TEXT NOT NULL,
                    `diff_json` TEXT,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `idx_device_audits_completed` ON `device_audits` (`completed_at_utc_ms`)"
            )

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `app_snapshots` (
                    `id` TEXT NOT NULL,
                    `audit_id` TEXT NOT NULL,
                    `package_name` TEXT NOT NULL,
                    `app_name` TEXT NOT NULL,
                    `version_name` TEXT,
                    `version_code` INTEGER NOT NULL,
                    `is_system_app` INTEGER NOT NULL,
                    `target_sdk` INTEGER NOT NULL,
                    `min_sdk` INTEGER,
                    `installed_at_utc_ms` INTEGER,
                    `updated_at_utc_ms` INTEGER,
                    `installer_package` TEXT,
                    `signing_cert_sha256` TEXT,
                    `is_debuggable` INTEGER,
                    `special_access_json` TEXT NOT NULL,
                    PRIMARY KEY(`id`),
                    FOREIGN KEY(`audit_id`) REFERENCES `device_audits`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `idx_app_snapshots_audit` ON `app_snapshots` (`audit_id`)"
            )
            db.execSQL(
                "CREATE UNIQUE INDEX IF NOT EXISTS `idx_app_snapshots_audit_pkg` ON `app_snapshots` (`audit_id`, `package_name`)"
            )

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `app_permissions` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `app_snapshot_id` TEXT NOT NULL,
                    `permission_name` TEXT NOT NULL,
                    `category` TEXT NOT NULL,
                    `requested` INTEGER NOT NULL,
                    `granted` INTEGER,
                    `is_sensitive` INTEGER NOT NULL,
                    FOREIGN KEY(`app_snapshot_id`) REFERENCES `app_snapshots`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `idx_app_permissions_snapshot` ON `app_permissions` (`app_snapshot_id`)"
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `idx_app_permissions_category` ON `app_permissions` (`category`)"
            )
        }
    }

    /**
     * Phase 4 (v2 -> v3): Adds PhishLens url_scans table while preserving all Phase 1 & Phase 2 tables.
     */
    val MIGRATION_2_3 = object : Migration(2, 3) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `url_scans` (
                    `id` TEXT NOT NULL,
                    `scanned_at_utc_ms` INTEGER NOT NULL,
                    `source` TEXT NOT NULL,
                    `raw_url_redacted` TEXT NOT NULL,
                    `normalized_url` TEXT NOT NULL,
                    `scheme` TEXT NOT NULL,
                    `host` TEXT NOT NULL,
                    `ascii_host` TEXT NOT NULL,
                    `display_host` TEXT NOT NULL,
                    `verdict` TEXT NOT NULL,
                    `checks_run_joined` TEXT NOT NULL,
                    `checks_not_run_joined` TEXT NOT NULL,
                    `safe_fetch_attempted` INTEGER NOT NULL,
                    `safe_fetch_completed` INTEGER NOT NULL,
                    `safe_fetch_blocked` INTEGER NOT NULL,
                    `safe_fetch_block_reason` TEXT,
                    `safe_fetch_final_url` TEXT,
                    `safe_fetch_final_host` TEXT,
                    `safe_fetch_resolved_ip` TEXT,
                    `safe_fetch_status_code` INTEGER,
                    `safe_fetch_content_type` TEXT,
                    `safe_fetch_page_title` TEXT,
                    `safe_fetch_error` TEXT,
                    `is_idn` INTEGER NOT NULL,
                    `is_shortener` INTEGER NOT NULL,
                    `is_ip_literal` INTEGER NOT NULL,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `index_url_scans_scanned_at_utc_ms` ON `url_scans` (`scanned_at_utc_ms`)"
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `index_url_scans_ascii_host_scanned_at_utc_ms` ON `url_scans` (`ascii_host`, `scanned_at_utc_ms`)"
            )
        }
    }

    /**
     * Phase 5 (v3 -> v4): Adds NetWatch connectivity & DNS policy tables while preserving
     * all Phase 1 (FileSleuth), Phase 2 (Device Security), and Phase 4 (PhishLens) tables.
     */
    val MIGRATION_3_4 = object : Migration(3, 4) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `monitor_sessions` (
                    `id` TEXT NOT NULL,
                    `started_at_utc_ms` INTEGER NOT NULL,
                    `ended_at_utc_ms` INTEGER,
                    `mode` TEXT NOT NULL,
                    `end_reason` TEXT,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `index_monitor_sessions_started_at_utc_ms` ON `monitor_sessions` (`started_at_utc_ms`)"
            )

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `network_transitions` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `occurred_at_utc_ms` INTEGER NOT NULL,
                    `primary_transport` TEXT NOT NULL,
                    `is_connected` INTEGER NOT NULL,
                    `is_metered` INTEGER NOT NULL,
                    `has_active_other_vpn` INTEGER NOT NULL,
                    `private_dns_mode` TEXT NOT NULL,
                    `private_dns_server_name` TEXT,
                    `dns_servers_joined` TEXT NOT NULL
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `index_network_transitions_occurred_at_utc_ms` ON `network_transitions` (`occurred_at_utc_ms`)"
            )

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `dns_observations` (
                    `id` TEXT NOT NULL,
                    `observed_at_utc_ms` INTEGER NOT NULL,
                    `domain_norm` TEXT NOT NULL,
                    `qtype` INTEGER NOT NULL,
                    `action` TEXT NOT NULL,
                    `matched_rule` TEXT,
                    `mode_label` TEXT NOT NULL,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `index_dns_observations_observed_at_utc_ms` ON `dns_observations` (`observed_at_utc_ms`)"
            )
            db.execSQL(
                "CREATE INDEX IF NOT EXISTS `index_dns_observations_domain_norm_observed_at_utc_ms` ON `dns_observations` (`domain_norm`, `observed_at_utc_ms`)"
            )

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `dns_domain_stats` (
                    `domain_norm` TEXT NOT NULL,
                    `total_count` INTEGER NOT NULL,
                    `blocked_count` INTEGER NOT NULL,
                    `first_seen_utc_ms` INTEGER NOT NULL,
                    `last_seen_utc_ms` INTEGER NOT NULL,
                    PRIMARY KEY(`domain_norm`)
                )
                """.trimIndent()
            )
        }
    }

    /**
     * Observability & Diagnostics (v4 -> v5): Adds operation_runs, operation_steps,
     * and diagnostic_logs with full indexing and FK cascade while preserving all prior tables.
     */
    val MIGRATION_4_5 = object : Migration(4, 5) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `operation_runs` (
                    `id` TEXT NOT NULL,
                    `trace_id` TEXT NOT NULL,
                    `operation_type` TEXT NOT NULL,
                    `source_module` TEXT NOT NULL,
                    `trigger` TEXT NOT NULL,
                    `subject_kind` TEXT,
                    `subject_id` TEXT,
                    `started_at_utc_ms` INTEGER NOT NULL,
                    `finished_at_utc_ms` INTEGER,
                    `duration_ms` INTEGER,
                    `status` TEXT NOT NULL,
                    `summary_code` TEXT NOT NULL,
                    `summary_text` TEXT NOT NULL,
                    `app_version` TEXT NOT NULL,
                    `engine_version` TEXT NOT NULL,
                    `ruleset_version` TEXT,
                    `environment` TEXT NOT NULL,
                    `checks_run_count` INTEGER NOT NULL,
                    `checks_skipped_count` INTEGER NOT NULL,
                    `findings_count` INTEGER NOT NULL,
                    `limits_hit_count` INTEGER NOT NULL,
                    `result_ref_kind` TEXT,
                    `result_ref_id` TEXT,
                    `logging_completeness` TEXT NOT NULL,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_operation_runs_started_at_utc_ms` ON `operation_runs` (`started_at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_operation_runs_operation_type_started_at_utc_ms` ON `operation_runs` (`operation_type`, `started_at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_operation_runs_source_module_started_at_utc_ms` ON `operation_runs` (`source_module`, `started_at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_operation_runs_status_started_at_utc_ms` ON `operation_runs` (`status`, `started_at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_operation_runs_trace_id` ON `operation_runs` (`trace_id`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_operation_runs_result_ref_kind_result_ref_id` ON `operation_runs` (`result_ref_kind`, `result_ref_id`)")

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `operation_steps` (
                    `id` TEXT NOT NULL,
                    `operation_id` TEXT NOT NULL,
                    `sequence_no` INTEGER NOT NULL,
                    `stage_code` TEXT NOT NULL,
                    `stage_label` TEXT NOT NULL,
                    `status` TEXT NOT NULL,
                    `started_at_utc_ms` INTEGER NOT NULL,
                    `finished_at_utc_ms` INTEGER,
                    `duration_ms` INTEGER,
                    `bytes_input` INTEGER,
                    `bytes_output` INTEGER,
                    `items_processed` INTEGER,
                    `items_emitted` INTEGER,
                    `skip_reason_code` TEXT,
                    `limit_code` TEXT,
                    `error_code` TEXT,
                    `error_type` TEXT,
                    `details_json` TEXT,
                    PRIMARY KEY(`id`),
                    FOREIGN KEY(`operation_id`) REFERENCES `operation_runs`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                )
                """.trimIndent()
            )
            db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_operation_steps_operation_id_sequence_no` ON `operation_steps` (`operation_id`, `sequence_no`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_operation_steps_stage_code` ON `operation_steps` (`stage_code`)")

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `diagnostic_logs` (
                    `id` TEXT NOT NULL,
                    `at_utc_ms` INTEGER NOT NULL,
                    `level` TEXT NOT NULL,
                    `component` TEXT NOT NULL,
                    `code` TEXT NOT NULL,
                    `message` TEXT NOT NULL,
                    `operation_id` TEXT,
                    `trace_id` TEXT,
                    `exception_type` TEXT,
                    `stack_summary` TEXT,
                    `details_json` TEXT,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_diagnostic_logs_at_utc_ms` ON `diagnostic_logs` (`at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_diagnostic_logs_level_at_utc_ms` ON `diagnostic_logs` (`level`, `at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_diagnostic_logs_component_at_utc_ms` ON `diagnostic_logs` (`component`, `at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_diagnostic_logs_operation_id` ON `diagnostic_logs` (`operation_id`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_diagnostic_logs_trace_id` ON `diagnostic_logs` (`trace_id`)")
        }
    }

    /**
     * Wave 3 / F1 (v5 -> v6): Adds Batch File Scanning tables (`scan_batches` and `scan_batch_items`)
     * with cascading FK and indices while preserving all existing tables.
     */
    val MIGRATION_5_6 = object : Migration(5, 6) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `scan_batches` (
                    `id` TEXT NOT NULL,
                    `started_at_utc_ms` INTEGER NOT NULL,
                    `completed_at_utc_ms` INTEGER,
                    `status` TEXT NOT NULL,
                    `total_count` INTEGER NOT NULL,
                    `completed_count` INTEGER NOT NULL,
                    `failed_count` INTEGER NOT NULL,
                    `skipped_count` INTEGER NOT NULL,
                    `cancelled_count` INTEGER NOT NULL,
                    `flagged_count` INTEGER NOT NULL,
                    `total_bytes_processed` INTEGER NOT NULL,
                    `operation_id` TEXT,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_scan_batches_started_at_utc_ms` ON `scan_batches` (`started_at_utc_ms`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_scan_batches_status_started_at_utc_ms` ON `scan_batches` (`status`, `started_at_utc_ms`)")

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `scan_batch_items` (
                    `id` TEXT NOT NULL,
                    `batch_id` TEXT NOT NULL,
                    `sequence_no` INTEGER NOT NULL,
                    `uri_string` TEXT NOT NULL,
                    `display_name` TEXT NOT NULL,
                    `declared_size_bytes` INTEGER,
                    `status` TEXT NOT NULL,
                    `analysis_id` TEXT,
                    `verdict` TEXT,
                    `error_code` TEXT,
                    `error_message` TEXT,
                    `started_at_utc_ms` INTEGER,
                    `completed_at_utc_ms` INTEGER,
                    PRIMARY KEY(`id`),
                    FOREIGN KEY(`batch_id`) REFERENCES `scan_batches`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                )
                """.trimIndent()
            )
            db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_scan_batch_items_batch_id_sequence_no` ON `scan_batch_items` (`batch_id`, `sequence_no`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_scan_batch_items_analysis_id` ON `scan_batch_items` (`analysis_id`)")
        }
    }

    /**
     * Wave 5 / F3 (v6 -> v7): Adds File Integrity Watchlist tables (`watchlist_entries` and
     * `watchlist_verifications`) storing ONLY cryptographic SHA-256 baselines and verification
     * metadata (never file bytes).
     */
    val MIGRATION_6_7 = object : Migration(6, 7) {
        override fun migrate(db: SupportSQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `watchlist_entries` (
                    `id` TEXT NOT NULL,
                    `label` TEXT NOT NULL,
                    `baseline_sha256` TEXT NOT NULL,
                    `baseline_size_bytes` INTEGER NOT NULL,
                    `detected_type` TEXT NOT NULL,
                    `source_analysis_id` TEXT,
                    `source_uri_string` TEXT,
                    `created_at_utc_ms` INTEGER NOT NULL,
                    `last_verified_at_utc_ms` INTEGER,
                    `last_outcome` TEXT NOT NULL,
                    PRIMARY KEY(`id`)
                )
                """.trimIndent()
            )
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_watchlist_entries_baseline_sha256` ON `watchlist_entries` (`baseline_sha256`)")
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_watchlist_entries_created_at_utc_ms` ON `watchlist_entries` (`created_at_utc_ms`)")

            db.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `watchlist_verifications` (
                    `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                    `entry_id` TEXT NOT NULL,
                    `verified_at_utc_ms` INTEGER NOT NULL,
                    `outcome` TEXT NOT NULL,
                    `observed_sha256` TEXT,
                    `observed_size_bytes` INTEGER,
                    `size_delta_bytes` INTEGER,
                    `failure_reason` TEXT,
                    FOREIGN KEY(`entry_id`) REFERENCES `watchlist_entries`(`id`) ON UPDATE NO ACTION ON DELETE CASCADE
                )
                """.trimIndent()
            )
            db.execSQL("CREATE INDEX IF NOT EXISTS `index_watchlist_verifications_entry_id_verified_at_utc_ms` ON `watchlist_verifications` (`entry_id`, `verified_at_utc_ms`)")
        }
    }

    val ALL: Array<Migration> = arrayOf(
        MIGRATION_1_2,
        MIGRATION_2_3,
        MIGRATION_3_4,
        MIGRATION_4_5,
        MIGRATION_5_6,
        MIGRATION_6_7
    )
}
