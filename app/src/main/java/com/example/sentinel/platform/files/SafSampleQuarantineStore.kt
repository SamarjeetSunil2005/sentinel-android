package com.example.sentinel.platform.files

import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.provider.OpenableColumns
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.FileImportTelemetry
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.entity.ImportedSampleData
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.file.BatchCandidateInput
import com.example.sentinel.engine.file.EntropyAnalysisResult
import com.example.sentinel.engine.file.EntropyAnalyzer
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.HexFormatter
import com.example.sentinel.engine.file.HexPage
import com.example.sentinel.engine.file.ImportSizeLimitExceededException
import com.example.sentinel.engine.file.MagicByteDetector
import com.example.sentinel.engine.file.StreamingHasher
import com.example.sentinel.engine.file.StringsExtractionResult
import com.example.sentinel.engine.file.StringsExtractor
import com.example.sentinel.engine.file.WatchlistHashObservation
import com.example.sentinel.engine.model.LimitKind
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.security.MessageDigest

/**
 * Sole owner of SAF ContentResolver stream intake and private quarantine file storage.
 *
 * Security invariants:
 * - Never uses user-supplied filenames or extensions for quarantine paths (random ULID only).
 * - Stores samples inside context.noBackupFilesDir/quarantine/ (excluded from backup & MediaStore).
 * - Enforces byte-by-byte size cap during streaming copy (50 MiB default / 100 MiB hard cap).
 * - Checks coroutine cancellation on every chunk and deletes partial files on any failure/cancel.
 */
class SafSampleQuarantineStore(
    private val context: Context,
    private val quarantineRootDir: File = File(context.noBackupFilesDir, QUARANTINE_DIR_NAME)
) : SampleQuarantineStore {

    override suspend fun inspectUriMetadata(uriString: String): BatchCandidateInput {
        val uri = runCatching { Uri.parse(uriString) }.getOrNull()
        val metadata = if (uri != null) queryMetadata(uri) else UriMetadata(null, null, null)
        return BatchCandidateInput(
            uriString = uriString,
            displayName = metadata.displayName ?: "Selected file",
            declaredSizeBytes = metadata.sizeBytes,
            mimeType = metadata.declaredMime
        )
    }

    override suspend fun computeFileHashFromUri(
        uriString: String,
        maxBytes: Long
    ): Outcome<WatchlistHashObservation> {
        val uri = try {
            Uri.parse(uriString)
        } catch (_: Exception) {
            return Outcome.Failure(DomainError.UnreadableSource("Invalid file URI."))
        }
        val metadata = queryMetadata(uri)
        val knownSize = metadata.sizeBytes
        if (knownSize != null && knownSize > maxBytes) {
            return Outcome.Failure(
                DomainError.ImportSizeExceeded(
                    limitHit = LimitHit(
                        kind = LimitKind.IMPORT_SIZE,
                        limit = maxBytes,
                        observed = knownSize,
                        stage = "watchlist_precheck"
                    ),
                    limitMiB = (maxBytes / ResourceBudget.ONE_MIB).coerceAtLeast(1L).toInt()
                )
            )
        }

        val inputStream = try {
            context.contentResolver.openInputStream(uri)
        } catch (_: SecurityException) {
            return Outcome.Failure(
                DomainError.UnreadableSource(
                    detail = "File permission expired or was revoked. Select the file again to compare.",
                    isPermissionDenied = true
                )
            )
        } catch (e: Exception) {
            return Outcome.Failure(
                DomainError.UnreadableSource(
                    "Unable to open file: ${DiagnosticRedactor.sanitizeText(e.message ?: "error")}"
                )
            )
        } ?: return Outcome.Failure(DomainError.UnreadableSource("Selected file returned an empty stream."))

        val coroutineContext = currentCoroutineContext()
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            val buffer = ByteArray(64 * 1024)
            val header = ByteArray(64)
            var headerLen = 0
            var totalBytes = 0L

            inputStream.use { input ->
                while (true) {
                    coroutineContext.ensureActive()
                    val read = input.read(buffer)
                    if (read == -1) break
                    if (read == 0) continue
                    totalBytes += read
                    if (totalBytes > maxBytes) {
                        return Outcome.Failure(
                            DomainError.ImportSizeExceeded(
                                limitHit = LimitHit(
                                    kind = LimitKind.IMPORT_SIZE,
                                    limit = maxBytes,
                                    observed = totalBytes,
                                    stage = "watchlist_stream_hash"
                                ),
                                limitMiB = (maxBytes / ResourceBudget.ONE_MIB).coerceAtLeast(1L).toInt()
                            )
                        )
                    }
                    if (headerLen < header.size) {
                        val copyLen = minOf(read, header.size - headerLen)
                        System.arraycopy(buffer, 0, header, headerLen, copyLen)
                        headerLen += copyLen
                    }
                    digest.update(buffer, 0, read)
                }
            }

            val sha256Hex = digest.digest().joinToString("") { "%02x".format(it) }
            val detected = MagicByteDetector.detect(header.copyOf(headerLen), totalBytes).detectedType
            Outcome.Success(
                WatchlistHashObservation(
                    sha256 = sha256Hex,
                    sizeBytes = totalBytes,
                    displayName = metadata.displayName,
                    detectedType = detected
                )
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: SecurityException) {
            Outcome.Failure(
                DomainError.UnreadableSource(
                    detail = "File permission expired or was revoked. Select the file again to compare.",
                    isPermissionDenied = true
                )
            )
        } catch (ioe: IOException) {
            Outcome.Failure(
                DomainError.UnreadableSource(
                    "I/O error while reading file: ${DiagnosticRedactor.sanitizeText(ioe.message ?: "io error")}"
                )
            )
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            Outcome.Failure(
                DomainError.Unexpected(
                    "Integrity check failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}"
                )
            )
        }
    }

    override suspend fun importFromUri(
        uriString: String,
        budget: ResourceBudget,
        onProgress: (ImportProgress) -> Unit
    ): Outcome<ImportedSampleData> {
        val uri = try {
            Uri.parse(uriString)
        } catch (e: Exception) {
            return Outcome.Failure(DomainError.UnreadableSource("Invalid file URI."))
        }

        val metadataStart = SystemClock.elapsedRealtimeNanos()
        val metadata = queryMetadata(uri)
        val metadataDurationMs = ((SystemClock.elapsedRealtimeNanos() - metadataStart).coerceAtLeast(0L)) / 1_000_000L
        val knownSize = metadata.sizeBytes

        val limitCheckStart = SystemClock.elapsedRealtimeNanos()
        // Fast fail before opening stream if provider declares size strictly above cap
        if (knownSize != null && knownSize > budget.maxImportBytes) {
            return Outcome.Failure(
                DomainError.ImportSizeExceeded(
                    limitHit = LimitHit(
                        kind = LimitKind.IMPORT_SIZE,
                        limit = budget.maxImportBytes,
                        observed = knownSize,
                        stage = "saf_precheck"
                    ),
                    limitMiB = (budget.maxImportBytes / ResourceBudget.ONE_MIB).toInt()
                )
            )
        }
        val limitCheckDurationMs = ((SystemClock.elapsedRealtimeNanos() - limitCheckStart).coerceAtLeast(0L)) / 1_000_000L

        if (!quarantineRootDir.exists() && !quarantineRootDir.mkdirs()) {
            return Outcome.Failure(
                DomainError.StorageUnavailable("Unable to create private quarantine directory.")
            )
        }

        val relativeName = Ulid.generate()
        val stagingFile = File(quarantineRootDir, "$relativeName$STAGING_SUFFIX")
        val targetFile = File(quarantineRootDir, relativeName)
        val coroutineContext = currentCoroutineContext()

        val openStart = SystemClock.elapsedRealtimeNanos()
        val inputStream = try {
            context.contentResolver.openInputStream(uri)
        } catch (se: SecurityException) {
            return Outcome.Failure(
                DomainError.UnreadableSource(
                    detail = "Permission denied reading selected file.",
                    isPermissionDenied = true
                )
            )
        } catch (e: Exception) {
            return Outcome.Failure(
                DomainError.UnreadableSource("Unable to open selected file: ${DiagnosticRedactor.sanitizeText(e.message ?: "error")}")
            )
        } ?: return Outcome.Failure(DomainError.UnreadableSource("Selected file returned an empty stream."))
        val sourceOpenDurationMs = ((SystemClock.elapsedRealtimeNanos() - openStart).coerceAtLeast(0L)) / 1_000_000L

        return try {
            onProgress(
                ImportProgress(
                    stageLabel = "Preparing your file…",
                    bytesProcessed = 0L,
                    totalBytesKnown = knownSize
                )
            )

            val hashResult = inputStream.use { input ->
                FileOutputStream(stagingFile).use { output ->
                    val res = StreamingHasher.copyAndHash(
                        input = input,
                        output = output,
                        budget = budget,
                        checkCancelled = { coroutineContext.ensureActive() },
                        onProgress = { bytesRead ->
                            onProgress(
                                ImportProgress(
                                    stageLabel = "Checking file information…",
                                    bytesProcessed = bytesRead,
                                    totalBytesKnown = knownSize
                                )
                            )
                        },
                        progressMinBytesDelta = StreamingHasher.RECOMMENDED_PROGRESS_BYTES_DELTA,
                        progressMinIntervalNanos = StreamingHasher.RECOMMENDED_PROGRESS_INTERVAL_NANOS
                    )
                    output.flush()
                    try {
                        output.fd.sync()
                    } catch (_: IOException) {
                        // Best-effort sync; some simulated filesystems do not support fsync
                    }
                    res
                }
            }

            if (!stagingFile.renameTo(targetFile)) {
                safeDeleteFile(stagingFile)
                safeDeleteFile(targetFile)
                return Outcome.Failure(
                    DomainError.StorageUnavailable("Unable to finalize private quarantine copy.")
                )
            }

            Outcome.Success(
                ImportedSampleData(
                    quarantineRelativePath = relativeName,
                    originalFileName = metadata.displayName,
                    declaredMime = metadata.declaredMime,
                    sizeBytes = hashResult.totalBytes,
                    sha256 = hashResult.sha256,
                    sha1 = hashResult.sha1,
                    md5 = hashResult.md5,
                    headerBytes = hashResult.headerBytes,
                    importTelemetry = FileImportTelemetry(
                        sourceOpenDurationMs = sourceOpenDurationMs,
                        metadataReadDurationMs = metadataDurationMs,
                        importLimitCheckDurationMs = limitCheckDurationMs,
                        quarantineCopyDurationMs = hashResult.copyIoNanos / 1_000_000L,
                        sha256DurationMs = hashResult.sha256Nanos / 1_000_000L,
                        sha1DurationMs = hashResult.sha1Nanos / 1_000_000L,
                        md5DurationMs = hashResult.md5Nanos / 1_000_000L
                    )
                )
            )
        } catch (ce: CancellationException) {
            safeDeleteFile(stagingFile)
            safeDeleteFile(targetFile)
            throw ce
        } catch (limitEx: ImportSizeLimitExceededException) {
            safeDeleteFile(stagingFile)
            safeDeleteFile(targetFile)
            Outcome.Failure(
                DomainError.ImportSizeExceeded(
                    limitHit = LimitHit(
                        kind = LimitKind.IMPORT_SIZE,
                        limit = limitEx.limitBytes,
                        observed = limitEx.observedBytes,
                        stage = "saf_stream_copy"
                    ),
                    limitMiB = (limitEx.limitBytes / ResourceBudget.ONE_MIB).toInt()
                )
            )
        } catch (ioe: IOException) {
            safeDeleteFile(stagingFile)
            safeDeleteFile(targetFile)
            if (isStorageFullException(ioe)) {
                Outcome.Failure(
                    DomainError.StorageUnavailable(
                        "Not enough internal storage space to copy the selected file."
                    )
                )
            } else {
                Outcome.Failure(
                    DomainError.UnreadableSource(
                        "I/O error while reading file: ${DiagnosticRedactor.sanitizeText(ioe.message ?: "io error")}"
                    )
                )
            }
        } catch (t: Throwable) {
            safeDeleteFile(stagingFile)
            safeDeleteFile(targetFile)
            if (DiagnosticRedactor.isFatalError(t)) throw t
            Outcome.Failure(
                DomainError.Unexpected(
                    "Import failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "unknown error")}"
                )
            )
        }
    }

    override suspend fun deleteQuarantineFile(relativePath: String): Boolean {
        val file = resolveSafeQuarantineFile(relativePath) ?: return false
        return safeDeleteFile(file)
    }

    override suspend fun deleteAllQuarantineFiles(): Int {
        if (!quarantineRootDir.exists()) return 0
        var deleted = 0
        quarantineRootDir.listFiles()?.forEach { child ->
            if (child.isFile && safeDeleteFile(child)) {
                deleted++
            }
        }
        return deleted
    }

    override suspend fun cleanupOrphanStagingFiles(): Int {
        if (!quarantineRootDir.exists() || !quarantineRootDir.isDirectory) return 0
        var removed = 0
        quarantineRootDir.listFiles()?.forEach { child ->
            if (child.isFile && child.name.endsWith(STAGING_SUFFIX) && safeDeleteFile(child)) {
                removed++
            }
        }
        return removed
    }

    override fun quarantineFileExists(relativePath: String): Boolean {
        val file = resolveSafeQuarantineFile(relativePath) ?: return false
        return file.exists() && file.isFile
    }

    override suspend fun readHexPage(
        relativePath: String,
        offset: Long,
        pageSize: Int
    ): Outcome<HexPage> {
        val file = resolveSafeQuarantineFile(relativePath)
            ?: return Outcome.Failure(DomainError.NotFound("Invalid quarantine path."))
        if (!file.exists() || !file.isFile) {
            return Outcome.Failure(DomainError.NotFound("Quarantine copy is no longer stored on device."))
        }
        val safePageSize = pageSize.coerceIn(16, 4096)
        return try {
            RandomAccessFile(file, "r").use { raf ->
                val totalLength = raf.length()
                val safeOffset = offset.coerceIn(0L, totalLength)
                raf.seek(safeOffset)
                val remaining = (totalLength - safeOffset).coerceAtMost(safePageSize.toLong()).toInt()
                val buffer = ByteArray(remaining)
                var readTotal = 0
                var consecutiveZeros = 0
                while (readTotal < remaining) {
                    val n = raf.read(buffer, readTotal, remaining - readTotal)
                    if (n == -1) break
                    if (n == 0) {
                        consecutiveZeros++
                        if (consecutiveZeros >= MAX_ZERO_READS) break
                        continue
                    }
                    consecutiveZeros = 0
                    readTotal += n
                }
                val slice = if (readTotal == buffer.size) buffer else buffer.copyOf(readTotal)
                Outcome.Success(
                    HexFormatter.formatPage(
                        offset = safeOffset,
                        totalFileSizeBytes = totalLength,
                        bytes = slice,
                        pageSize = safePageSize
                    )
                )
            }
        } catch (ioe: IOException) {
            Outcome.Failure(
                DomainError.UnreadableSource(
                    "Unable to read hex bytes: ${DiagnosticRedactor.sanitizeText(ioe.message ?: "io error")}"
                )
            )
        }
    }

    override suspend fun extractStrings(
        relativePath: String,
        minLength: Int,
        maxStrings: Int
    ): Outcome<StringsExtractionResult> {
        val file = resolveSafeQuarantineFile(relativePath)
            ?: return Outcome.Failure(DomainError.NotFound("Invalid quarantine path."))
        if (!file.exists() || !file.isFile) {
            return Outcome.Failure(DomainError.NotFound("Quarantine copy is no longer stored on device."))
        }
        return try {
            BufferedInputStream(FileInputStream(file)).use { input ->
                Outcome.Success(
                    StringsExtractor.extract(
                        input = input,
                        totalFileBytes = file.length(),
                        minLength = minLength,
                        maxStrings = maxStrings
                    )
                )
            }
        } catch (ioe: IOException) {
            Outcome.Failure(
                DomainError.UnreadableSource(
                    "Unable to extract strings: ${DiagnosticRedactor.sanitizeText(ioe.message ?: "io error")}"
                )
            )
        }
    }

    override suspend fun analyzeEntropy(
        relativePath: String,
        detectedType: FileType
    ): Outcome<EntropyAnalysisResult> {
        val file = resolveSafeQuarantineFile(relativePath)
            ?: return Outcome.Failure(DomainError.NotFound("Invalid quarantine path."))
        if (!file.exists() || !file.isFile) {
            return Outcome.Failure(DomainError.NotFound("Quarantine copy is no longer stored on device."))
        }
        return try {
            BufferedInputStream(FileInputStream(file)).use { input ->
                Outcome.Success(
                    EntropyAnalyzer.analyze(
                        input = input,
                        totalFileBytes = file.length(),
                        detectedType = detectedType
                    )
                )
            }
        } catch (ioe: IOException) {
            Outcome.Failure(
                DomainError.UnreadableSource(
                    "Unable to compute file entropy: ${DiagnosticRedactor.sanitizeText(ioe.message ?: "io error")}"
                )
            )
        }
    }

    private fun resolveSafeQuarantineFile(relativePath: String): File? {
        if (relativePath.isBlank() ||
            relativePath.contains('/') ||
            relativePath.contains('\\') ||
            relativePath.contains("..") ||
            relativePath.contains('\u0000') ||
            relativePath.endsWith(STAGING_SUFFIX)
        ) {
            return null
        }
        val candidate = File(quarantineRootDir, relativePath)
        val rootCanonical = quarantineRootDir.canonicalPath
        val candidateCanonical = candidate.canonicalPath
        return if (candidateCanonical.startsWith(rootCanonical + File.separator)) candidate else null
    }

    private fun safeDeleteFile(file: File): Boolean {
        return try {
            if (file.exists()) file.delete() else false
        } catch (_: SecurityException) {
            false
        }
    }

    private data class UriMetadata(
        val displayName: String?,
        val sizeBytes: Long?,
        val declaredMime: String?
    )

    private fun queryMetadata(uri: Uri): UriMetadata {
        var displayName: String? = null
        var sizeBytes: Long? = null
        val declaredMime = try {
            context.contentResolver.getType(uri)
        } catch (_: Exception) {
            null
        }

        try {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        displayName = cursor.getString(nameIdx)
                    }
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        val raw = cursor.getLong(sizeIdx)
                        if (raw >= 0L) sizeBytes = raw
                    }
                }
            }
        } catch (_: Exception) {
            // Fall back to URI last path segment if provider doesn't expose OpenableColumns
        }

        if (displayName.isNullOrBlank()) {
            displayName = uri.lastPathSegment?.substringAfterLast('/')
        }

        return UriMetadata(
            displayName = sanitizeDisplayName(displayName),
            sizeBytes = sizeBytes,
            declaredMime = declaredMime?.trim()?.take(128)?.ifBlank { null }
        )
    }

    companion object {
        const val QUARANTINE_DIR_NAME = "quarantine"
        const val STAGING_SUFFIX = ".part"
        private const val MAX_DISPLAY_NAME_LENGTH = 255
        private const val MAX_ZERO_READS = 64

        internal fun sanitizeDisplayName(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val leaf = raw.replace('\\', '/').substringAfterLast('/')
            val cleaned = buildString(minOf(leaf.length, MAX_DISPLAY_NAME_LENGTH)) {
                for (ch in leaf) {
                    if (length >= MAX_DISPLAY_NAME_LENGTH) break
                    if (ch == '\u0000' || Character.isISOControl(ch)) continue
                    append(ch)
                }
            }.replace("..", "_").trim().trimStart('.')
            return cleaned.takeIf { it.isNotEmpty() }
        }

        internal fun isStorageFullException(ioe: IOException): Boolean {
            var current: Throwable? = ioe
            var depth = 0
            while (current != null && depth < 6) {
                val msg = current.message.orEmpty().lowercase()
                if (msg.contains("enospc") ||
                    msg.contains("no space left") ||
                    msg.contains("edquot") ||
                    msg.contains("disk full") ||
                    msg.contains("quota exceeded")
                ) {
                    return true
                }
                current = current.cause
                depth++
            }
            return false
        }
    }
}
