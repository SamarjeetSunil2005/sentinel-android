package com.example.sentinel.engine.file

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Exhaustive unit test suite for [ApkStructureValidator] and layered APK identification (§4.3).
 *
 * Covers all 14 structural fixtures without relying on any external APK binary,
 * plus verification that [GenericFileAnalyzer] never claims verified APK structure or
 * signature verification while isolated parsing (PoC-0.2) is not active.
 */
class ApkStructureValidatorTest {

    // Minimal valid Android Binary XML header (RES_XML_TYPE = 0x0003, headerSize = 8, chunkSize = 16)
    private fun validBinaryAxmlBytes(): ByteArray = ByteBuffer.allocate(16)
        .order(ByteOrder.LITTLE_ENDIAN)
        .putShort(0x0003.toShort())
        .putShort(0x0008.toShort())
        .putInt(16)
        .putShort(0x0001.toShort()) // RES_STRING_POOL_TYPE
        .putShort(0x0008.toShort())
        .putInt(8)
        .array()

    private fun buildZip(
        entries: List<Pair<String, ByteArray>>,
        stored: Boolean = false
    ): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            entries.forEach { (name, payload) ->
                val entry = ZipEntry(name)
                if (stored) {
                    entry.method = ZipEntry.STORED
                    entry.size = payload.size.toLong()
                    entry.compressedSize = payload.size.toLong()
                    val crc = java.util.zip.CRC32().apply { update(payload) }.value
                    entry.crc = crc
                }
                zos.putNextEntry(entry)
                zos.write(payload)
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    @Test
    fun fixture01_validSyntheticApk_verifiesStructureAndLeavesSignatureUnchecked() {
        val apk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to "dex\n035\u0000payload".toByteArray(),
                "resources.arsc" to byteArrayOf(0x02, 0x00, 0x0C, 0x00, 0x0C, 0x00, 0x00, 0x00)
            )
        )
        val result = ApkStructureValidator.validate(bytes = apk, declaredExtension = "apk")
        assertEquals(FileType.ZIP, result.containerFormat)
        assertEquals("apk", result.declaredExtension)
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, result.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, result.structureValidation)
        assertEquals(SignatureStatus.NOT_CHECKED, result.signatureStatus)
        assertTrue(result.hasAndroidManifest)
        assertTrue(result.hasValidBinaryManifestHeader)
        assertEquals(1, result.dexEntryCount)
        assertTrue(result.hasResourcesArsc)
    }

    @Test
    fun fixture02_validApkRenamedToZip_verifiesApkStructureByContentNotExtension() {
        val apk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to "dex\n035\u0000".toByteArray()
            )
        )
        val result = ApkStructureValidator.validate(bytes = apk, declaredExtension = "zip")
        assertEquals("zip", result.declaredExtension)
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, result.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, result.structureValidation)
    }

    @Test
    fun fixture03_ordinaryZipRenamedToApk_classifiedAsNotApk() {
        val zip = buildZip(
            listOf(
                "README.txt" to "Just a normal zip archive".toByteArray(),
                "docs/notes.md" to "# Hello".toByteArray()
            )
        )
        val result = ApkStructureValidator.validate(bytes = zip, declaredExtension = "apk")
        assertEquals(FileType.ZIP, result.containerFormat)
        assertEquals("apk", result.declaredExtension)
        assertEquals(PackageFormat.NOT_APK, result.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, result.structureValidation)
        assertTrue(result.issues.contains(ApkStructureIssueCode.MISSING_ANDROID_MANIFEST))
    }

    @Test
    fun fixture04_zipWithMalformedPlainTextManifest_failsStructureValidation() {
        val badManifestApk = buildZip(
            listOf(
                "AndroidManifest.xml" to "<manifest package=\"com.fake\"/>".toByteArray(),
                "classes.dex" to "dex\n035\u0000".toByteArray()
            )
        )
        val result = ApkStructureValidator.validate(bytes = badManifestApk, declaredExtension = "apk")
        assertEquals(PackageFormat.UNVERIFIED, result.packageFormat)
        assertEquals(StructureValidationState.FAILED, result.structureValidation)
        assertTrue(result.hasAndroidManifest)
        assertFalse(result.hasValidBinaryManifestHeader)
        assertTrue(result.issues.contains(ApkStructureIssueCode.MALFORMED_ANDROID_MANIFEST))
    }

    @Test
    fun fixture05_zipWithNoManifestButDex_classifiedAsNotApk() {
        val noManifest = buildZip(
            listOf(
                "classes.dex" to "dex\n035\u0000".toByteArray(),
                "resources.arsc" to byteArrayOf(1, 2, 3, 4)
            )
        )
        val result = ApkStructureValidator.validate(bytes = noManifest, declaredExtension = "apk")
        assertEquals(PackageFormat.NOT_APK, result.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, result.structureValidation)
        assertFalse(result.hasAndroidManifest)
        assertTrue(result.issues.contains(ApkStructureIssueCode.MISSING_ANDROID_MANIFEST))
    }

    @Test
    fun fixture06_truncatedApk_failsCleanlyWithoutCrash() {
        val validApk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to ByteArray(256) { 0x41 }
            )
        )
        val truncated = validApk.copyOf(validApk.size / 2)
        val result = ApkStructureValidator.validate(bytes = truncated, declaredExtension = "apk")
        assertEquals(StructureValidationState.FAILED, result.structureValidation)
        assertTrue(
            result.issues.contains(ApkStructureIssueCode.TRUNCATED_ARCHIVE) ||
                result.issues.contains(ApkStructureIssueCode.CORRUPT_CENTRAL_DIRECTORY)
        )
    }

    @Test
    fun fixture07_corruptCentralDirectory_failsSafely() {
        val validApk = buildZip(listOf("AndroidManifest.xml" to validBinaryAxmlBytes()))
        val corrupted = validApk.copyOf()
        // Corrupt the PK\x01\x02 central directory signature bytes
        for (i in 0 until corrupted.size - 3) {
            if (corrupted[i] == 0x50.toByte() &&
                corrupted[i + 1] == 0x4B.toByte() &&
                corrupted[i + 2] == 0x01.toByte() &&
                corrupted[i + 3] == 0x02.toByte()
            ) {
                corrupted[i + 2] = 0xFF.toByte()
                break
            }
        }
        val result = ApkStructureValidator.validate(bytes = corrupted, declaredExtension = "apk")
        assertEquals(StructureValidationState.FAILED, result.structureValidation)
        assertTrue(result.issues.contains(ApkStructureIssueCode.CORRUPT_CENTRAL_DIRECTORY))
    }

    @Test
    fun fixture08_zip64Markers_reportedAsPartialUnsupportedZip64() {
        val validApk = buildZip(listOf("AndroidManifest.xml" to validBinaryAxmlBytes()))
        val zip64 = validApk.copyOf()
        // Locate EOCD (PK\x05\x06) and overwrite entry count field (+10..+11) with 0xFFFF sentinel
        val eocdPos = (zip64.size - 22 downTo 0).first { i ->
            zip64[i] == 0x50.toByte() && zip64[i + 1] == 0x4B.toByte() &&
                zip64[i + 2] == 0x05.toByte() && zip64[i + 3] == 0x06.toByte()
        }
        zip64[eocdPos + 10] = 0xFF.toByte()
        zip64[eocdPos + 11] = 0xFF.toByte()

        val result = ApkStructureValidator.validate(bytes = zip64, declaredExtension = "apk")
        assertEquals(StructureValidationState.PARTIAL, result.structureValidation)
        assertTrue(result.issues.contains(ApkStructureIssueCode.ZIP64_UNSUPPORTED))
    }

    @Test
    fun fixture09_multiDexApk_countsAllClassesDexEntries() {
        val multiDex = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to "dex\n035\u0000".toByteArray(),
                "classes2.dex" to "dex\n035\u0000".toByteArray(),
                "classes3.dex" to "dex\n035\u0000".toByteArray()
            )
        )
        val result = ApkStructureValidator.validate(bytes = multiDex, declaredExtension = "apk")
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, result.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, result.structureValidation)
        assertEquals(3, result.dexEntryCount)
    }

    @Test
    fun fixture10_nativeOnlyOrResourceOnlyApkWithNoDex_stillVerifiesWithValidManifest() {
        val nativeOnly = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "resources.arsc" to byteArrayOf(0x02, 0x00, 0x0C, 0x00),
                "lib/arm64-v8a/libengine.so" to byteArrayOf(0x7F, 0x45, 0x4C, 0x46)
            )
        )
        val result = ApkStructureValidator.validate(bytes = nativeOnly, declaredExtension = "apk")
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, result.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, result.structureValidation)
        assertEquals(0, result.dexEntryCount)
        assertTrue(result.hasNativeLibs)
    }

    @Test
    fun fixture11_apkWithMetaInfEntries_stillReportsSignatureNotCheckedBecauseCryptoNotRun() {
        val metaInfApk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to "dex\n035\u0000".toByteArray(),
                "META-INF/MANIFEST.MF" to "Manifest-Version: 1.0\n".toByteArray(),
                "META-INF/CERT.SF" to "Signature-Version: 1.0\n".toByteArray(),
                "META-INF/CERT.RSA" to byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x00)
            )
        )
        val result = ApkStructureValidator.validate(bytes = metaInfApk, declaredExtension = "apk")
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, result.packageFormat)
        assertTrue(result.hasSignatureBlockFiles)
        assertEquals(SignatureStatus.NOT_CHECKED, result.signatureStatus)
    }

    @Test
    fun fixture12_pathTraversalEntry_flaggedAndFailsValidation() {
        val traversalApk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "../../evil.sh" to "echo pwn".toByteArray()
            )
        )
        val result = ApkStructureValidator.validate(bytes = traversalApk, declaredExtension = "apk")
        assertEquals(StructureValidationState.FAILED, result.structureValidation)
        assertTrue(result.issues.contains(ApkStructureIssueCode.PATH_TRAVERSAL_ENTRY))
    }

    @Test
    fun fixture13_polyglotTrailingDataAfterEocd_flaggedExplicitly() {
        val validApk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to "dex\n035\u0000".toByteArray()
            )
        )
        val trailing = "EXTRA_POLYGLOT_PAYLOAD_BYTES".toByteArray()
        val combined = validApk + trailing
        val result = ApkStructureValidator.validate(bytes = combined, declaredExtension = "apk")
        assertTrue(result.hasTrailingData)
        assertTrue(result.issues.contains(ApkStructureIssueCode.TRAILING_OR_POLYGLOT_DATA))
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, result.packageFormat)
    }

    @Test
    fun fixture14_archiveBombExtremeEntryCountCap_stopsBoundedWithPartialStatus() {
        val manyEntries = (1..20).map { i -> "res/raw/f$i.txt" to "x".toByteArray() } +
            ("AndroidManifest.xml" to validBinaryAxmlBytes())
        val zip = buildZip(manyEntries)
        // Enforce a tight cap of 5 entries to prove bounded traversal stops safely
        val result = ApkStructureValidator.validate(
            source = ByteArrayByteSource(zip),
            declaredExtension = "apk",
            maxEntries = 5
        )
        assertEquals(StructureValidationState.PARTIAL, result.structureValidation)
        assertTrue(result.issues.contains(ApkStructureIssueCode.ENTRY_LIMIT_EXCEEDED))
    }

    @Test
    fun genericFileAnalyzer_forSmartTubeApkFilename_neverClaimsVerifiedApkOrSignature() {
        val zipHeader = byteArrayOf(0x50, 0x4B, 0x03, 0x04) + ByteArray(60) { 0x00 }
        val result = GenericFileAnalyzer.analyze(
            originalFileName = "SmartTube_beta_32.93_universal.apk",
            declaredMime = "application/vnd.android.package-archive",
            sizeBytes = 42_000_000L,
            headerBytes = zipHeader
        )
        val layered = result.layeredClassification
        assertEquals(FileType.ZIP, layered.containerFormat)
        assertEquals("apk", layered.declaredExtension)
        assertEquals(PackageFormat.APK_CANDIDATE, layered.packageFormat)
        assertEquals(StructureValidationState.NOT_RUN, layered.structureValidation)
        assertEquals(SignatureStatus.NOT_CHECKED, layered.signatureStatus)
        assertTrue(
            result.checksNotRun.any { it.contains("APK structural validation", ignoreCase = true) }
        )
        assertTrue(
            result.checksNotRun.any { it.contains("signature verification", ignoreCase = true) }
        )
    }

    @Test
    fun fixture15_unixSymlinkEntry_flaggedAndRejected() {
        val apk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "assets/link" to "/etc/passwd".toByteArray()
            )
        ).copyOf()
        // Patch second CD entry: set versionMadeBy host OS = UNIX (3) and externalAttrs = 0xA1FF0000 (S_IFLNK)
        var found = 0
        for (i in 0 until apk.size - 46) {
            if (apk[i] == 0x50.toByte() && apk[i + 1] == 0x4B.toByte() &&
                apk[i + 2] == 0x01.toByte() && apk[i + 3] == 0x02.toByte()
            ) {
                found++
                if (found == 2) {
                    apk[i + 5] = 0x03 // UNIX
                    apk[i + 40] = 0xFF.toByte()
                    apk[i + 41] = 0xA1.toByte() // 0xA000 | 0x01FF
                    break
                }
            }
        }
        val result = ApkStructureValidator.validate(apk, declaredExtension = "apk")
        assertEquals(StructureValidationState.FAILED, result.structureValidation)
        assertEquals(PackageFormat.UNVERIFIED, result.packageFormat)
        assertTrue(result.issues.contains(ApkStructureIssueCode.SYMLINK_ENTRY))
    }

    @Test
    fun fixture16_overlappingLocalEntryOffsets_flaggedAndRejected() {
        val apk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to "dex\n035\u0000payload_bytes".toByteArray()
            ),
            stored = true
        ).copyOf()
        // Point second CD entry's localHeaderOffset (+42..+45) back to 0 so it overlaps entry 1
        var found = 0
        for (i in 0 until apk.size - 46) {
            if (apk[i] == 0x50.toByte() && apk[i + 1] == 0x4B.toByte() &&
                apk[i + 2] == 0x01.toByte() && apk[i + 3] == 0x02.toByte()
            ) {
                found++
                if (found == 2) {
                    apk[i + 42] = 0; apk[i + 43] = 0; apk[i + 44] = 0; apk[i + 45] = 0
                    break
                }
            }
        }
        val result = ApkStructureValidator.validate(apk, declaredExtension = "apk")
        assertEquals(StructureValidationState.FAILED, result.structureValidation)
        assertTrue(result.issues.contains(ApkStructureIssueCode.OVERLAPPING_ENTRIES))
    }

    @Test
    fun fixture17_extremeCompressionRatioZipBombHeader_flaggedAndRejected() {
        val apk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "res/raw/bomb.dat" to ByteArray(2048) { 0x00 }
            )
        ).copyOf()
        // Patch second CD entry's uncompressedSize (+24..+27) to 50 MiB while compressedSize stays tiny
        var found = 0
        for (i in 0 until apk.size - 46) {
            if (apk[i] == 0x50.toByte() && apk[i + 1] == 0x4B.toByte() &&
                apk[i + 2] == 0x01.toByte() && apk[i + 3] == 0x02.toByte()
            ) {
                found++
                if (found == 2) {
                    val hugeSize = 50 * 1024 * 1024
                    apk[i + 24] = (hugeSize and 0xFF).toByte()
                    apk[i + 25] = ((hugeSize ushr 8) and 0xFF).toByte()
                    apk[i + 26] = ((hugeSize ushr 16) and 0xFF).toByte()
                    apk[i + 27] = ((hugeSize ushr 24) and 0xFF).toByte()
                    break
                }
            }
        }
        val result = ApkStructureValidator.validate(apk, declaredExtension = "apk")
        assertEquals(StructureValidationState.FAILED, result.structureValidation)
        assertTrue(result.issues.contains(ApkStructureIssueCode.SUSPICIOUS_COMPRESSION_RATIO))
    }

    @Test
    fun fixture18_spoofedEocdInsideZipComment_stillLocatesTrueCentralDirectory() {
        val validApk = buildZip(
            listOf(
                "AndroidManifest.xml" to validBinaryAxmlBytes(),
                "classes.dex" to "dex\n035\u0000".toByteArray()
            )
        )
        // Build a 22-byte fake EOCD record placed inside the real EOCD's ZIP comment
        val fakeEocd = ByteArray(22)
        fakeEocd[0] = 0x50; fakeEocd[1] = 0x4B; fakeEocd[2] = 0x05; fakeEocd[3] = 0x06
        val withComment = validApk.copyOf(validApk.size + fakeEocd.size)
        val realEocdPos = validApk.size - 22
        withComment[realEocdPos + 20] = fakeEocd.size.toByte()
        withComment[realEocdPos + 21] = 0
        fakeEocd.copyInto(withComment, destinationOffset = validApk.size)

        val result = ApkStructureValidator.validate(withComment, declaredExtension = "apk")
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, result.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, result.structureValidation)
        assertFalse(result.hasTrailingData)
    }
}
