package com.example.sentinel.engine.file

import java.io.RandomAccessFile
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * Layered package/application format classification separate from container magic,
 * filename extension, structural validation, and cryptographic signature verification.
 */
enum class PackageFormat {
    APK_CANDIDATE,
    APK_STRUCTURE_VERIFIED,
    NOT_APK,
    UNVERIFIED
}

enum class StructureValidationState {
    VERIFIED,
    FAILED,
    NOT_RUN,
    PARTIAL
}

enum class SignatureStatus {
    VERIFIED,
    INVALID,
    UNSIGNED_OR_UNKNOWN,
    NOT_CHECKED
}

enum class ApkStructureIssueCode {
    NOT_A_ZIP_CONTAINER,
    TRUNCATED_ARCHIVE,
    CORRUPT_CENTRAL_DIRECTORY,
    ZIP64_UNSUPPORTED,
    ENCRYPTED_ENTRIES,
    PATH_TRAVERSAL_ENTRY,
    MISSING_ANDROID_MANIFEST,
    MALFORMED_ANDROID_MANIFEST,
    DUPLICATE_CRITICAL_ENTRY,
    ENTRY_LIMIT_EXCEEDED,
    CENTRAL_DIRECTORY_LIMIT_EXCEEDED,
    TRAILING_OR_POLYGLOT_DATA,
    SYMLINK_ENTRY,
    OVERLAPPING_ENTRIES,
    OUT_OF_BOUNDS_OFFSET,
    SUSPICIOUS_COMPRESSION_RATIO
}

/**
 * Separates all five identification layers so filename extensions, generic ZIP magic,
 * APK structure, and cryptographic signatures are never conflated.
 */
data class LayeredFileClassification(
    val containerFormat: FileType,
    val declaredExtension: String?,
    val packageFormat: PackageFormat,
    val structureValidation: StructureValidationState,
    val signatureStatus: SignatureStatus,
    val entryCount: Int = 0,
    val dexEntryCount: Int = 0,
    val hasAndroidManifest: Boolean = false,
    val hasValidBinaryManifestHeader: Boolean = false,
    val hasResourcesArsc: Boolean = false,
    val hasNativeLibs: Boolean = false,
    val hasSignatureBlockFiles: Boolean = false,
    val hasTrailingData: Boolean = false,
    val issues: List<ApkStructureIssueCode> = emptyList(),
    val summaryNote: String? = null
) {
    companion object {
        private val APK_CANDIDATE_EXTENSIONS = setOf("apk", "xapk", "apks", "apkm")

        /**
         * Derives an honest layered classification from generic Phase 1 magic-byte identification.
         * Never marks structureValidation as VERIFIED or packageFormat as APK_STRUCTURE_VERIFIED
         * from filename extension or generic ZIP header bytes alone.
         */
        fun fromGenericScan(
            detectedType: FileType,
            originalFileName: String?,
            declaredMime: String?
        ): LayeredFileClassification {
            val extension = GenericFileAnalyzer.extractExtension(originalFileName)
            val normalizedMime = declaredMime?.trim()?.lowercase()
            val containerFormat = if (detectedType == FileType.APK_ARCHIVE) FileType.ZIP else detectedType
            val isZipContainer = containerFormat == FileType.ZIP
            val looksApkByHint = detectedType == FileType.APK_ARCHIVE ||
                extension in APK_CANDIDATE_EXTENSIONS ||
                normalizedMime == "application/vnd.android.package-archive"

            val packageFormat = when {
                isZipContainer && looksApkByHint -> PackageFormat.APK_CANDIDATE
                isZipContainer -> PackageFormat.UNVERIFIED
                else -> PackageFormat.NOT_APK
            }

            val summaryNote = when {
                isZipContainer && looksApkByHint ->
                    "ZIP container signature confirmed; Android APK structure has not been verified (isolated parser required)."
                isZipContainer ->
                    "ZIP container signature confirmed; archive structure was not inspected."
                else -> null
            }

            return LayeredFileClassification(
                containerFormat = containerFormat,
                declaredExtension = extension,
                packageFormat = packageFormat,
                structureValidation = StructureValidationState.NOT_RUN,
                signatureStatus = SignatureStatus.NOT_CHECKED,
                summaryNote = summaryNote
            )
        }
    }
}

/**
 * Minimal pure-Kotlin seekable byte source so ApkStructureValidator never depends on android.* APIs
 * and never reads whole files into memory.
 */
interface SeekableByteSource {
    val sizeBytes: Long
    fun readAt(offset: Long, destination: ByteArray, destOffset: Int = 0, length: Int = destination.size): Int
}

class ByteArrayByteSource(private val bytes: ByteArray) : SeekableByteSource {
    override val sizeBytes: Long = bytes.size.toLong()

    override fun readAt(offset: Long, destination: ByteArray, destOffset: Int, length: Int): Int {
        if (offset < 0L || offset >= bytes.size.toLong() || length <= 0) return 0
        val available = (bytes.size.toLong() - offset).coerceAtMost(length.toLong()).toInt()
        bytes.copyInto(destination, destinationOffset = destOffset, startIndex = offset.toInt(), endIndex = offset.toInt() + available)
        return available
    }
}

class RandomAccessFileByteSource(private val raf: RandomAccessFile) : SeekableByteSource {
    override val sizeBytes: Long = raf.length()

    override fun readAt(offset: Long, destination: ByteArray, destOffset: Int, length: Int): Int {
        if (offset < 0L || offset >= sizeBytes || length <= 0) return 0
        raf.seek(offset)
        var total = 0
        var zeroReads = 0
        while (total < length) {
            val r = raf.read(destination, destOffset + total, length - total)
            if (r == -1) break
            if (r == 0) {
                zeroReads++
                if (zeroReads >= 64) break
                continue
            }
            zeroReads = 0
            total += r
        }
        return total
    }
}

/**
 * Pure-Kotlin bounded, non-extracting ZIP Central Directory and Android APK structural validator.
 *
 * Security invariants:
 * - Never extracts files to disk, never executes or installs anything, never invokes a shell.
 * - Never trusts filename extensions or generic PK magic bytes alone.
 * - Enforces strict entry-count, central-directory byte size, and manifest-header decompression caps.
 * - Keeps cryptographic signature status strictly independent from structural validation
 *   (signatureStatus stays NOT_CHECKED until a verified cryptographic APK signature verifier runs).
 * - Intended to execute inside an isolated parser process once PoC-0.2 passes on physical hardware;
 *   never silently substituted into the main-process generic scan.
 */
object ApkStructureValidator {

    const val DEFAULT_MAX_ENTRIES = 20_000
    const val DEFAULT_MAX_CENTRAL_DIR_BYTES = 4 * 1024 * 1024 // 4 MiB
    private const val MAX_EOCD_SEARCH_WINDOW = 65_557 // 22-byte EOCD + 65,535-byte max ZIP comment
    private const val EOCD_MIN_SIZE = 22
    private const val EOCD_SIGNATURE = 0x06054b50
    private const val ZIP64_EOCD_LOCATOR_SIGNATURE = 0x07064b50
    private const val CENTRAL_DIR_HEADER_SIGNATURE = 0x02014b50
    private const val LOCAL_FILE_HEADER_SIGNATURE = 0x04034b50
    private const val AXML_TYPE_XML = 0x0003
    private const val AXML_HEADER_SIZE = 0x0008
    private const val MAX_MANIFEST_COMPRESSED_PROBE_BYTES = 8 * 1024
    private const val MANIFEST_HEADER_PROBE_BYTES = 16
    private const val MAX_SAFE_COMPRESSION_RATIO = 100L
    private const val MIN_RATIO_CHECK_UNCOMPRESSED_BYTES = 1_048_576L // 1 MiB

    fun validate(
        bytes: ByteArray,
        declaredExtension: String? = null,
        maxEntries: Int = DEFAULT_MAX_ENTRIES,
        maxCentralDirBytes: Int = DEFAULT_MAX_CENTRAL_DIR_BYTES
    ): LayeredFileClassification = validate(
        source = ByteArrayByteSource(bytes),
        declaredExtension = declaredExtension,
        maxEntries = maxEntries,
        maxCentralDirBytes = maxCentralDirBytes
    )

    fun validate(
        source: SeekableByteSource,
        declaredExtension: String? = null,
        maxEntries: Int = DEFAULT_MAX_ENTRIES,
        maxCentralDirBytes: Int = DEFAULT_MAX_CENTRAL_DIR_BYTES
    ): LayeredFileClassification {
        val ext = declaredExtension?.trim()?.lowercase()?.removePrefix(".")?.takeIf { it.isNotEmpty() }
        val fileSize = source.sizeBytes

        // 1. Check ZIP local/empty magic at byte 0
        if (fileSize < 4L) {
            return failedClassification(
                containerFormat = if (fileSize == 0L) FileType.EMPTY else FileType.UNKNOWN_BINARY,
                declaredExtension = ext,
                packageFormat = PackageFormat.NOT_APK,
                issues = listOf(ApkStructureIssueCode.NOT_A_ZIP_CONTAINER),
                summaryNote = "File is smaller than a valid ZIP container header."
            )
        }

        val prefix = ByteArray(4)
        source.readAt(0L, prefix, 0, 4)
        val startsWithPk = prefix[0] == 0x50.toByte() && prefix[1] == 0x4B.toByte() &&
            ((prefix[2] == 0x03.toByte() && prefix[3] == 0x04.toByte()) ||
                (prefix[2] == 0x05.toByte() && prefix[3] == 0x06.toByte()) ||
                (prefix[2] == 0x07.toByte() && prefix[3] == 0x08.toByte()))
        if (!startsWithPk) {
            return failedClassification(
                containerFormat = FileType.UNKNOWN_BINARY,
                declaredExtension = ext,
                packageFormat = PackageFormat.NOT_APK,
                issues = listOf(ApkStructureIssueCode.NOT_A_ZIP_CONTAINER),
                summaryNote = "File does not begin with a ZIP container signature."
            )
        }

        if (fileSize < EOCD_MIN_SIZE.toLong()) {
            return failedClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                issues = listOf(ApkStructureIssueCode.TRUNCATED_ARCHIVE),
                summaryNote = "ZIP container is truncated before the End of Central Directory record."
            )
        }

        // 2. Locate EOCD scanning backwards within bounded tail window
        val tailLen = minOf(fileSize, MAX_EOCD_SEARCH_WINDOW.toLong()).toInt()
        val tailStart = fileSize - tailLen.toLong()
        val tail = ByteArray(tailLen)
        val tailRead = source.readAt(tailStart, tail, 0, tailLen)
        if (tailRead < EOCD_MIN_SIZE) {
            return failedClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                issues = listOf(ApkStructureIssueCode.TRUNCATED_ARCHIVE),
                summaryNote = "Unable to read the archive tail to locate the ZIP central directory."
            )
        }

        var exactValidatedEocd = -1
        var trailingValidatedEocd = -1
        var fallbackEocd = -1
        val cdMagicProbe = ByteArray(4)
        for (pos in (tailRead - EOCD_MIN_SIZE) downTo 0) {
            if (readUInt32LE(tail, pos) == EOCD_SIGNATURE.toLong()) {
                val candCommentLen = readUInt16LE(tail, pos + 20)
                val candEnd = pos + EOCD_MIN_SIZE + candCommentLen
                if (candEnd <= tailRead) {
                    if (fallbackEocd < 0) fallbackEocd = pos
                    val candEocdOffset = tailStart + pos.toLong()
                    val candEntries = readUInt16LE(tail, pos + 10)
                    val candCdSize = readUInt32LE(tail, pos + 12)
                    val candCdOffset = readUInt32LE(tail, pos + 16)
                    val candZip64 = candEntries == 0xFFFF || candCdSize == 0xFFFFFFFFL || candCdOffset == 0xFFFFFFFFL
                    val structurallyPlausible = candZip64 || (
                        candCdOffset >= 0L &&
                            candCdSize <= candEocdOffset &&
                            candCdOffset <= candEocdOffset - candCdSize &&
                            ((candCdSize == 0L && candEntries == 0 && candEocdOffset == 0L) || (
                                candCdSize > 0L && candEntries > 0 &&
                                    source.readAt(candCdOffset, cdMagicProbe, 0, 4) == 4 &&
                                    readUInt32LE(cdMagicProbe, 0) == CENTRAL_DIR_HEADER_SIGNATURE.toLong()
                                ))
                        )
                    if (structurallyPlausible) {
                        if (candEnd == tailRead && exactValidatedEocd < 0) {
                            exactValidatedEocd = pos
                            break
                        } else if (trailingValidatedEocd < 0) {
                            trailingValidatedEocd = pos
                        }
                    }
                }
            }
        }
        val eocdLocalPos = when {
            exactValidatedEocd >= 0 -> exactValidatedEocd
            trailingValidatedEocd >= 0 -> trailingValidatedEocd
            else -> fallbackEocd
        }

        if (eocdLocalPos < 0) {
            return failedClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                issues = listOf(ApkStructureIssueCode.TRUNCATED_ARCHIVE),
                summaryNote = "No valid ZIP End of Central Directory record was found; the archive may be truncated or corrupt."
            )
        }

        val issues = linkedSetOf<ApkStructureIssueCode>()
        val eocdFileOffset = tailStart + eocdLocalPos.toLong()
        val commentLen = readUInt16LE(tail, eocdLocalPos + 20)
        val eocdEndOffset = eocdFileOffset + EOCD_MIN_SIZE.toLong() + commentLen.toLong()
        val hasTrailingData = eocdEndOffset < fileSize
        if (hasTrailingData) {
            issues += ApkStructureIssueCode.TRAILING_OR_POLYGLOT_DATA
        }

        val diskNumber = readUInt16LE(tail, eocdLocalPos + 4)
        val cdStartDisk = readUInt16LE(tail, eocdLocalPos + 6)
        val totalEntriesRaw = readUInt16LE(tail, eocdLocalPos + 10)
        val cdSizeRaw = readUInt32LE(tail, eocdLocalPos + 12)
        val cdOffsetRaw = readUInt32LE(tail, eocdLocalPos + 16)

        // Check for ZIP64 locator immediately preceding EOCD or 0xFFFF / 0xFFFFFFFF sentinels
        val hasZip64Locator = eocdLocalPos >= 20 &&
            readUInt32LE(tail, eocdLocalPos - 20) == ZIP64_EOCD_LOCATOR_SIGNATURE.toLong()
        val hasZip64Sentinel = totalEntriesRaw == 0xFFFF ||
            cdSizeRaw == 0xFFFFFFFFL ||
            cdOffsetRaw == 0xFFFFFFFFL ||
            diskNumber == 0xFFFF ||
            cdStartDisk == 0xFFFF

        if (hasZip64Locator || hasZip64Sentinel) {
            issues += ApkStructureIssueCode.ZIP64_UNSUPPORTED
            return LayeredFileClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                structureValidation = StructureValidationState.PARTIAL,
                signatureStatus = SignatureStatus.NOT_CHECKED,
                hasTrailingData = hasTrailingData,
                issues = issues.toList(),
                summaryNote = "ZIP64 archive markers were detected; ZIP64 central-directory parsing is not yet supported."
            )
        }

        // 3. Enforce central directory bounds and archive-bomb caps
        if (totalEntriesRaw > maxEntries) {
            issues += ApkStructureIssueCode.ENTRY_LIMIT_EXCEEDED
            return LayeredFileClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                structureValidation = StructureValidationState.PARTIAL,
                signatureStatus = SignatureStatus.NOT_CHECKED,
                entryCount = totalEntriesRaw,
                hasTrailingData = hasTrailingData,
                issues = issues.toList(),
                summaryNote = "Archive declares $totalEntriesRaw entries, exceeding the bounded inspection limit ($maxEntries)."
            )
        }

        if (cdSizeRaw > maxCentralDirBytes.toLong()) {
            issues += ApkStructureIssueCode.CENTRAL_DIRECTORY_LIMIT_EXCEEDED
            return LayeredFileClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                structureValidation = StructureValidationState.PARTIAL,
                signatureStatus = SignatureStatus.NOT_CHECKED,
                entryCount = totalEntriesRaw,
                hasTrailingData = hasTrailingData,
                issues = issues.toList(),
                summaryNote = "ZIP central directory ($cdSizeRaw bytes) exceeds the bounded inspection cap."
            )
        }

        if (cdOffsetRaw < 0L || cdOffsetRaw + cdSizeRaw > eocdFileOffset) {
            issues += ApkStructureIssueCode.CORRUPT_CENTRAL_DIRECTORY
            return failedClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                issues = issues.toList(),
                hasTrailingData = hasTrailingData,
                summaryNote = "ZIP central directory offset or size falls outside the archive bounds."
            )
        }

        // 4. Parse Central Directory entries strictly within bounds
        val cdBytes = ByteArray(cdSizeRaw.toInt())
        val cdRead = source.readAt(cdOffsetRaw, cdBytes, 0, cdBytes.size)
        if (cdRead != cdBytes.size) {
            issues += ApkStructureIssueCode.TRUNCATED_ARCHIVE
            return failedClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                issues = issues.toList(),
                hasTrailingData = hasTrailingData,
                summaryNote = "Could not read the full ZIP central directory."
            )
        }

        var cursor = 0
        var parsedEntries = 0
        var manifestEntryCount = 0
        var resourcesArscCount = 0
        var primaryDexCount = 0
        var manifestLocalHeaderOffset = -1L
        var manifestCompressionMethod = -1
        var manifestCompressedSize = 0L
        var manifestUncompressedSize = 0L
        var manifestEncrypted = false
        var dexEntryCount = 0
        var hasResourcesArsc = false
        var hasNativeLibs = false
        var hasSignatureBlockFiles = false
        var hasEncryptedEntries = false
        var hasPathTraversal = false
        var hasSymlinkEntry = false
        var hasOutOfBoundsOffset = false
        var hasSuspiciousCompressionRatio = false
        val localRanges = ArrayList<Pair<Long, Long>>(minOf(totalEntriesRaw, 256))

        while (cursor < cdBytes.size && parsedEntries < totalEntriesRaw) {
            if (cursor + 46 > cdBytes.size) {
                issues += ApkStructureIssueCode.CORRUPT_CENTRAL_DIRECTORY
                return failedClassification(
                    containerFormat = FileType.ZIP,
                    declaredExtension = ext,
                    packageFormat = PackageFormat.UNVERIFIED,
                    entryCount = parsedEntries,
                    issues = issues.toList(),
                    hasTrailingData = hasTrailingData,
                    summaryNote = "Truncated entry header inside ZIP central directory."
                )
            }
            if (readUInt32LE(cdBytes, cursor) != CENTRAL_DIR_HEADER_SIGNATURE.toLong()) {
                issues += ApkStructureIssueCode.CORRUPT_CENTRAL_DIRECTORY
                return failedClassification(
                    containerFormat = FileType.ZIP,
                    declaredExtension = ext,
                    packageFormat = PackageFormat.UNVERIFIED,
                    entryCount = parsedEntries,
                    issues = issues.toList(),
                    hasTrailingData = hasTrailingData,
                    summaryNote = "Invalid ZIP central directory entry signature at entry #$parsedEntries."
                )
            }

            val versionMadeBy = readUInt16LE(cdBytes, cursor + 4)
            val flags = readUInt16LE(cdBytes, cursor + 8)
            val method = readUInt16LE(cdBytes, cursor + 10)
            val compSize = readUInt32LE(cdBytes, cursor + 20)
            val uncompSize = readUInt32LE(cdBytes, cursor + 24)
            val nameLen = readUInt16LE(cdBytes, cursor + 28)
            val extraLen = readUInt16LE(cdBytes, cursor + 30)
            val entryCommentLen = readUInt16LE(cdBytes, cursor + 32)
            val externalFileAttrs = readUInt32LE(cdBytes, cursor + 38)
            val localHeaderOffset = readUInt32LE(cdBytes, cursor + 42)

            val nextCursorLong = cursor.toLong() + 46L + nameLen.toLong() + extraLen.toLong() + entryCommentLen.toLong()
            if (nextCursorLong > cdBytes.size.toLong()) {
                issues += ApkStructureIssueCode.CORRUPT_CENTRAL_DIRECTORY
                return failedClassification(
                    containerFormat = FileType.ZIP,
                    declaredExtension = ext,
                    packageFormat = PackageFormat.UNVERIFIED,
                    entryCount = parsedEntries,
                    issues = issues.toList(),
                    hasTrailingData = hasTrailingData,
                    summaryNote = "ZIP central directory entry extends past central directory bounds."
                )
            }
            val nextCursor = nextCursorLong.toInt()

            if ((flags and 0x0001) != 0) {
                hasEncryptedEntries = true
            }

            // Detect UNIX symbolic link entries (versionMadeBy host OS == 3 && S_IFLNK 0120000)
            val hostOs = (versionMadeBy ushr 8) and 0xFF
            val unixMode = ((externalFileAttrs ushr 16) and 0xFFFFL).toInt()
            if (hostOs == 3 && (unixMode and 0xF000) == 0xA000) {
                hasSymlinkEntry = true
            }

            // Bounds check for every entry's local header and compressed payload
            val minEntryEnd = localHeaderOffset + 30L + nameLen.toLong() + compSize
            if (localHeaderOffset < 0L || localHeaderOffset + 30L > cdOffsetRaw || minEntryEnd > cdOffsetRaw) {
                hasOutOfBoundsOffset = true
            } else {
                localRanges.add(localHeaderOffset to minEntryEnd)
            }

            // Extreme compression ratio / zip-bomb heuristic
            if (method == 8) {
                if ((compSize == 0L && uncompSize > 0L) ||
                    (uncompSize >= MIN_RATIO_CHECK_UNCOMPRESSED_BYTES && compSize > 0L && (uncompSize / compSize) > MAX_SAFE_COMPRESSION_RATIO)
                ) {
                    hasSuspiciousCompressionRatio = true
                }
            }

            val entryName = decodeEntryName(cdBytes, cursor + 46, nameLen, (flags and 0x0800) != 0)
            if (entryName == null || !isSafeEntryPath(entryName)) {
                hasPathTraversal = true
            } else {
                when {
                    entryName == "AndroidManifest.xml" -> {
                        manifestEntryCount++
                        if (manifestEntryCount == 1) {
                            manifestLocalHeaderOffset = localHeaderOffset
                            manifestCompressionMethod = method
                            manifestCompressedSize = compSize
                            manifestUncompressedSize = uncompSize
                            manifestEncrypted = (flags and 0x0001) != 0
                        }
                    }
                    isRootDexEntry(entryName) -> {
                        dexEntryCount++
                        if (entryName == "classes.dex") primaryDexCount++
                    }
                    entryName == "resources.arsc" -> {
                        hasResourcesArsc = true
                        resourcesArscCount++
                    }
                    entryName.startsWith("lib/") && entryName.endsWith(".so") -> hasNativeLibs = true
                    isSignatureBlockEntry(entryName) -> hasSignatureBlockFiles = true
                }
            }

            parsedEntries++
            cursor = nextCursor
            if (parsedEntries > maxEntries) {
                issues += ApkStructureIssueCode.ENTRY_LIMIT_EXCEEDED
                return LayeredFileClassification(
                    containerFormat = FileType.ZIP,
                    declaredExtension = ext,
                    packageFormat = PackageFormat.UNVERIFIED,
                    structureValidation = StructureValidationState.PARTIAL,
                    signatureStatus = SignatureStatus.NOT_CHECKED,
                    entryCount = parsedEntries,
                    hasTrailingData = hasTrailingData,
                    issues = issues.toList(),
                    summaryNote = "Entry inspection cap ($maxEntries) reached."
                )
            }
        }

        if (parsedEntries != totalEntriesRaw) {
            issues += ApkStructureIssueCode.CORRUPT_CENTRAL_DIRECTORY
            return failedClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.UNVERIFIED,
                entryCount = parsedEntries,
                issues = issues.toList(),
                hasTrailingData = hasTrailingData,
                summaryNote = "ZIP central directory declared $totalEntriesRaw entries but only $parsedEntries could be parsed."
            )
        }

        // Check for overlapping local-entry byte ranges (classic archive smuggling / Janus-style trick)
        var hasOverlappingEntries = false
        if (localRanges.size > 1) {
            localRanges.sortBy { it.first }
            var prevEnd = localRanges[0].second
            for (i in 1 until localRanges.size) {
                val (start, end) = localRanges[i]
                if (start < prevEnd) {
                    hasOverlappingEntries = true
                    break
                }
                if (end > prevEnd) prevEnd = end
            }
        }

        val hasDuplicateCritical = manifestEntryCount > 1 || resourcesArscCount > 1 || primaryDexCount > 1
        if (hasEncryptedEntries) issues += ApkStructureIssueCode.ENCRYPTED_ENTRIES
        if (hasPathTraversal) issues += ApkStructureIssueCode.PATH_TRAVERSAL_ENTRY
        if (hasSymlinkEntry) issues += ApkStructureIssueCode.SYMLINK_ENTRY
        if (hasOutOfBoundsOffset) issues += ApkStructureIssueCode.OUT_OF_BOUNDS_OFFSET
        if (hasOverlappingEntries) issues += ApkStructureIssueCode.OVERLAPPING_ENTRIES
        if (hasSuspiciousCompressionRatio) issues += ApkStructureIssueCode.SUSPICIOUS_COMPRESSION_RATIO
        if (hasDuplicateCritical) issues += ApkStructureIssueCode.DUPLICATE_CRITICAL_ENTRY

        val hasBlockingStructuralAnomaly = hasPathTraversal ||
            hasSymlinkEntry ||
            hasOutOfBoundsOffset ||
            hasOverlappingEntries ||
            hasSuspiciousCompressionRatio ||
            hasDuplicateCritical

        // 5. Evaluate AndroidManifest.xml presence & bounded Android Binary XML (AXML) header check
        if (manifestEntryCount == 0) {
            issues += ApkStructureIssueCode.MISSING_ANDROID_MANIFEST
            return LayeredFileClassification(
                containerFormat = FileType.ZIP,
                declaredExtension = ext,
                packageFormat = PackageFormat.NOT_APK,
                structureValidation = if (hasBlockingStructuralAnomaly) StructureValidationState.FAILED else StructureValidationState.VERIFIED,
                signatureStatus = SignatureStatus.NOT_CHECKED,
                entryCount = parsedEntries,
                dexEntryCount = dexEntryCount,
                hasAndroidManifest = false,
                hasValidBinaryManifestHeader = false,
                hasResourcesArsc = hasResourcesArsc,
                hasNativeLibs = hasNativeLibs,
                hasSignatureBlockFiles = hasSignatureBlockFiles,
                hasTrailingData = hasTrailingData,
                issues = issues.toList(),
                summaryNote = "Valid ZIP central directory ($parsedEntries entries), but no AndroidManifest.xml entry was found."
            )
        }

        val validBinaryManifest = !manifestEncrypted && verifyBinaryAndroidManifestHeader(
            source = source,
            localHeaderOffset = manifestLocalHeaderOffset,
            compressionMethod = manifestCompressionMethod,
            compressedSize = manifestCompressedSize,
            uncompressedSize = manifestUncompressedSize,
            maxBoundaryOffset = cdOffsetRaw
        )

        if (!validBinaryManifest) {
            issues += ApkStructureIssueCode.MALFORMED_ANDROID_MANIFEST
        }

        val structurePassed = validBinaryManifest && !hasBlockingStructuralAnomaly && !hasEncryptedEntries
        val packageFormat = when {
            structurePassed -> PackageFormat.APK_STRUCTURE_VERIFIED
            hasBlockingStructuralAnomaly || !validBinaryManifest -> PackageFormat.UNVERIFIED
            else -> PackageFormat.APK_CANDIDATE
        }
        val structureState = when {
            structurePassed -> StructureValidationState.VERIFIED
            hasEncryptedEntries && validBinaryManifest && !hasBlockingStructuralAnomaly -> StructureValidationState.PARTIAL
            else -> StructureValidationState.FAILED
        }

        val summaryNote = buildString {
            when {
                structurePassed -> {
                    append("Verified APK container structure ($parsedEntries entries, Android binary manifest header valid")
                    if (dexEntryCount > 0) append(", $dexEntryCount DEX file(s)")
                    if (hasNativeLibs) append(", native libs present")
                    if (hasResourcesArsc) append(", resources.arsc present")
                    append("). Cryptographic signature verification is separate and has not been run.")
                }
                !validBinaryManifest ->
                    append("AndroidManifest.xml entry is present, but its binary Android XML header is malformed or unreadable.")
                hasPathTraversal ->
                    append("Rejected archive structure because one or more ZIP entry names contain path traversal sequences.")
                hasSymlinkEntry ->
                    append("Rejected archive structure because one or more ZIP entries declare UNIX symbolic links.")
                hasOverlappingEntries || hasOutOfBoundsOffset ->
                    append("Rejected archive structure because ZIP entry offsets overlap or fall outside archive bounds.")
                hasSuspiciousCompressionRatio ->
                    append("Rejected archive structure because an entry declares an extreme compression ratio.")
                else ->
                    append("AndroidManifest.xml is present, but archive structural anomalies prevent verification.")
            }
        }

        return LayeredFileClassification(
            containerFormat = FileType.ZIP,
            declaredExtension = ext,
            packageFormat = packageFormat,
            structureValidation = structureState,
            // Signature state is strictly independent of structure validation; never claimed verified without apksig.
            signatureStatus = SignatureStatus.NOT_CHECKED,
            entryCount = parsedEntries,
            dexEntryCount = dexEntryCount,
            hasAndroidManifest = true,
            hasValidBinaryManifestHeader = validBinaryManifest,
            hasResourcesArsc = hasResourcesArsc,
            hasNativeLibs = hasNativeLibs,
            hasSignatureBlockFiles = hasSignatureBlockFiles,
            hasTrailingData = hasTrailingData,
            issues = issues.toList(),
            summaryNote = summaryNote
        )
    }

    private fun verifyBinaryAndroidManifestHeader(
        source: SeekableByteSource,
        localHeaderOffset: Long,
        compressionMethod: Int,
        compressedSize: Long,
        uncompressedSize: Long,
        maxBoundaryOffset: Long
    ): Boolean {
        if (localHeaderOffset < 0L || localHeaderOffset + 30L > maxBoundaryOffset) return false
        val lfh = ByteArray(30)
        if (source.readAt(localHeaderOffset, lfh, 0, 30) != 30) return false
        if (readUInt32LE(lfh, 0) != LOCAL_FILE_HEADER_SIGNATURE.toLong()) return false

        val lfhNameLen = readUInt16LE(lfh, 26)
        val lfhExtraLen = readUInt16LE(lfh, 28)
        val dataOffset = localHeaderOffset + 30L + lfhNameLen.toLong() + lfhExtraLen.toLong()
        if (dataOffset < 0L || dataOffset >= maxBoundaryOffset) return false

        val headerProbe = ByteArray(MANIFEST_HEADER_PROBE_BYTES)
        val headerBytesRead: Int = when (compressionMethod) {
            0 -> { // STORED
                if (uncompressedSize < 8L || dataOffset + 8L > maxBoundaryOffset) return false
                val toRead = minOf(MANIFEST_HEADER_PROBE_BYTES.toLong(), maxBoundaryOffset - dataOffset).toInt()
                source.readAt(dataOffset, headerProbe, 0, toRead)
            }
            8 -> { // DEFLATED — strictly bounded probe of first bytes only
                val compReadLen = minOf(
                    compressedSize.coerceAtLeast(0L),
                    minOf(MAX_MANIFEST_COMPRESSED_PROBE_BYTES.toLong(), maxBoundaryOffset - dataOffset)
                ).toInt()
                if (compReadLen <= 0) return false
                val compressedChunk = ByteArray(compReadLen)
                val actualRead = source.readAt(dataOffset, compressedChunk, 0, compReadLen)
                if (actualRead <= 0) return false
                val inflater = Inflater(true)
                try {
                    inflater.setInput(compressedChunk, 0, actualRead)
                    inflater.inflate(headerProbe, 0, MANIFEST_HEADER_PROBE_BYTES)
                } catch (_: DataFormatException) {
                    return false
                } finally {
                    inflater.end()
                }
            }
            else -> return false
        }

        if (headerBytesRead < 8) return false
        val resType = readUInt16LE(headerProbe, 0)
        val headerSize = readUInt16LE(headerProbe, 2)
        val chunkSize = readUInt32LE(headerProbe, 4)

        return resType == AXML_TYPE_XML &&
            headerSize == AXML_HEADER_SIZE &&
            chunkSize >= 8L &&
            (uncompressedSize == 0L || chunkSize <= uncompressedSize)
    }

    private fun decodeEntryName(bytes: ByteArray, offset: Int, length: Int, isUtf8Flag: Boolean): String? {
        if (length <= 0 || length > 1024) return null
        val charset = if (isUtf8Flag) StandardCharsets.UTF_8 else StandardCharsets.ISO_8859_1
        return try {
            charset.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(java.nio.ByteBuffer.wrap(bytes, offset, length))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    internal fun isSafeEntryPath(name: String): Boolean {
        if (name.isEmpty() || name.contains('\u0000') || name.contains('\\')) return false
        if (name.startsWith("/") || name.startsWith("~")) return false
        val segments = name.split('/')
        for (segment in segments) {
            if (segment == ".." || segment == ".") return false
        }
        return true
    }

    private fun isRootDexEntry(name: String): Boolean {
        if (name == "classes.dex") return true
        if (!name.startsWith("classes") || !name.endsWith(".dex") || name.contains('/')) return false
        val middle = name.removePrefix("classes").removeSuffix(".dex")
        return middle.isNotEmpty() && middle.all { it.isDigit() }
    }

    private fun isSignatureBlockEntry(name: String): Boolean {
        if (!name.startsWith("META-INF/")) return false
        val upper = name.uppercase()
        return upper.endsWith(".RSA") || upper.endsWith(".DSA") || upper.endsWith(".EC") || upper.endsWith(".SF")
    }

    private fun failedClassification(
        containerFormat: FileType,
        declaredExtension: String?,
        packageFormat: PackageFormat,
        issues: List<ApkStructureIssueCode>,
        entryCount: Int = 0,
        hasTrailingData: Boolean = false,
        summaryNote: String
    ): LayeredFileClassification = LayeredFileClassification(
        containerFormat = containerFormat,
        declaredExtension = declaredExtension,
        packageFormat = packageFormat,
        structureValidation = StructureValidationState.FAILED,
        signatureStatus = SignatureStatus.NOT_CHECKED,
        entryCount = entryCount,
        hasTrailingData = hasTrailingData,
        issues = issues,
        summaryNote = summaryNote
    )

    private fun readUInt16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readUInt32LE(buf: ByteArray, offset: Int): Long =
        (buf[offset].toLong() and 0xFFL) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 8) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 3].toLong() and 0xFFL) shl 24)
}
