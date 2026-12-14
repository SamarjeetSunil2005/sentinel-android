package com.example.sentinel.domain.platform

import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.file.BatchCandidateInput
import com.example.sentinel.engine.file.EntropyAnalysisResult
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.HexFormatter
import com.example.sentinel.engine.file.HexPage
import com.example.sentinel.engine.file.StringsExtractionResult
import com.example.sentinel.engine.file.StringsExtractor
import com.example.sentinel.engine.file.WatchlistHashObservation
import com.example.sentinel.engine.model.CapabilityStatus

interface SampleQuarantineStore {
    suspend fun inspectUriMetadata(uriString: String): BatchCandidateInput {
        val fallbackName = uriString.substringAfterLast('/').ifBlank { "Selected file" }
        return BatchCandidateInput(
            uriString = uriString,
            displayName = fallbackName,
            declaredSizeBytes = null,
            mimeType = null
        )
    }

    suspend fun importFromUri(
        uriString: String,
        budget: ResourceBudget,
        onProgress: (ImportProgress) -> Unit = {}
    ): Outcome<ImportedSampleData>

    suspend fun deleteQuarantineFile(relativePath: String): Boolean
    suspend fun deleteAllQuarantineFiles(): Int
    fun quarantineFileExists(relativePath: String): Boolean
    suspend fun cleanupOrphanStagingFiles(): Int = 0

    suspend fun readHexPage(
        relativePath: String,
        offset: Long,
        pageSize: Int = HexFormatter.DEFAULT_PAGE_SIZE
    ): Outcome<HexPage> = Outcome.Failure(DomainError.StorageUnavailable("Hex reader unavailable."))

    suspend fun extractStrings(
        relativePath: String,
        minLength: Int = StringsExtractor.DEFAULT_MIN_LENGTH,
        maxStrings: Int = StringsExtractor.DEFAULT_MAX_STRINGS
    ): Outcome<StringsExtractionResult> =
        Outcome.Failure(DomainError.StorageUnavailable("Strings reader unavailable."))

    suspend fun analyzeEntropy(
        relativePath: String,
        detectedType: FileType
    ): Outcome<EntropyAnalysisResult> =
        Outcome.Failure(DomainError.StorageUnavailable("Entropy reader unavailable."))

    /**
     * Streams SHA-256 directly from a SAF URI without copying any file bytes to disk.
     * Used by File Integrity Watchlist (F3).
     */
    suspend fun computeFileHashFromUri(
        uriString: String,
        maxBytes: Long = ResourceBudget.DEFAULT_IMPORT_CAP_BYTES
    ): Outcome<WatchlistHashObservation> =
        Outcome.Failure(DomainError.UnreadableSource("Direct URI hashing is unavailable."))
}

interface CapabilityInspector {
    fun inspectCurrentCapabilities(): List<CapabilityStatus>
}
