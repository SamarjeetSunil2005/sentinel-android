package com.example.sentinel.data.local.db.entity

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

@Entity(
    tableName = "url_scans",
    indices = [
        Index(value = ["scanned_at_utc_ms"]),
        Index(value = ["ascii_host", "scanned_at_utc_ms"])
    ]
)
data class UrlScanEntity(
    @PrimaryKey val id: String,
    @ColumnInfo(name = "scanned_at_utc_ms") val scannedAtUtcMs: Long,
    val source: String,
    @ColumnInfo(name = "raw_url_redacted") val rawUrlRedacted: String,
    @ColumnInfo(name = "normalized_url") val normalizedUrl: String,
    val scheme: String,
    val host: String,
    @ColumnInfo(name = "ascii_host") val asciiHost: String,
    @ColumnInfo(name = "display_host") val displayHost: String,
    val verdict: String,
    @ColumnInfo(name = "checks_run_joined") val checksRunJoined: String,
    @ColumnInfo(name = "checks_not_run_joined") val checksNotRunJoined: String,
    @ColumnInfo(name = "safe_fetch_attempted") val safeFetchAttempted: Boolean,
    @ColumnInfo(name = "safe_fetch_completed") val safeFetchCompleted: Boolean,
    @ColumnInfo(name = "safe_fetch_blocked") val safeFetchBlocked: Boolean,
    @ColumnInfo(name = "safe_fetch_block_reason") val safeFetchBlockReason: String?,
    @ColumnInfo(name = "safe_fetch_final_url") val safeFetchFinalUrl: String?,
    @ColumnInfo(name = "safe_fetch_final_host") val safeFetchFinalHost: String?,
    @ColumnInfo(name = "safe_fetch_resolved_ip") val safeFetchResolvedIp: String?,
    @ColumnInfo(name = "safe_fetch_status_code") val safeFetchStatusCode: Int?,
    @ColumnInfo(name = "safe_fetch_content_type") val safeFetchContentType: String?,
    @ColumnInfo(name = "safe_fetch_page_title") val safeFetchPageTitle: String?,
    @ColumnInfo(name = "safe_fetch_error") val safeFetchError: String?,
    @ColumnInfo(name = "is_idn") val isIdn: Boolean,
    @ColumnInfo(name = "is_shortener") val isShortener: Boolean,
    @ColumnInfo(name = "is_ip_literal") val isIpLiteral: Boolean
)
