package com.example.sentinel.domain.repository

import com.example.sentinel.engine.file.WatchlistEntryRecord
import com.example.sentinel.engine.file.WatchlistOutcome
import kotlinx.coroutines.flow.Flow

interface WatchlistRepository {
    fun observeEntries(): Flow<List<WatchlistEntryRecord>>

    suspend fun getEntryById(entryId: String): WatchlistEntryRecord?

    suspend fun addBaselineEntry(
        label: String,
        baselineSha256: String,
        baselineSizeBytes: Long,
        detectedType: String,
        sourceAnalysisId: String? = null,
        sourceUriString: String? = null
    ): WatchlistEntryRecord

    suspend fun recordVerification(
        entryId: String,
        verifiedAtUtcMs: Long,
        outcome: WatchlistOutcome,
        observedSha256: String? = null,
        observedSizeBytes: Long? = null,
        sizeDeltaBytes: Long? = null,
        failureReason: String? = null,
        updatedSourceUriString: String? = null
    ): WatchlistEntryRecord?

    suspend fun deleteEntry(entryId: String)
}
