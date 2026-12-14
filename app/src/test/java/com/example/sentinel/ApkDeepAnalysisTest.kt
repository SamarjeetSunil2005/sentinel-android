package com.example.sentinel

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.android.apksig.ApkSigner
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.platform.IsolatedApkAnalysisOutcome
import com.example.sentinel.domain.platform.IsolatedApkAnalyzer
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.usecase.RunDeepApkAnalysisUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.file.ApkDeepAnalysisJson
import com.example.sentinel.engine.file.ApkDeepAnalyzer
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.file.StructureValidationState
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.platform.files.SafSampleQuarantineStore
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Stage C tests for BinaryXmlManifestParser, ApkDeepAnalyzer, ApkSignatureVerifier (apksig),
 * IPC JSON bounds, and strict zero-fallback isolation enforcement in RunDeepApkAnalysisUseCase.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class ApkDeepAnalysisTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val clock = object : SentinelClock {
        override fun nowUtcMs(): Long = 1_770_100_000_000L
    }

    @Test
    fun validApkWithBinaryManifestMultiDexNativeAbisAndRiskyFlags_extractsMetadataAndFindings() {
        val manifestBytes = buildBinaryManifest(
            packageName = "com.example.riskyapp",
            versionName = "2.4.1",
            versionCode = 241,
            minSdk = 24,
            targetSdk = 33,
            debuggable = true,
            testOnly = true,
            allowBackup = true,
            cleartext = true,
            permissions = listOf(
                "android.permission.INTERNET",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.BIND_ACCESSIBILITY_SERVICE"
            ),
            exportedActivityName = "com.example.riskyapp.OpenActivity",
            extraStrings = listOf("https://telemetry-drop.example/collect")
        )
        val dexHeader = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00, 0x01, 0x02, 0x03, 0x04)
        val apkBytes = buildZipBytes(
            linkedMapOf(
                "AndroidManifest.xml" to manifestBytes,
                "classes.dex" to dexHeader,
                "classes2.dex" to dexHeader,
                "resources.arsc" to byteArrayOf(0x02, 0x00, 0x0C, 0x00),
                "lib/arm64-v8a/libcrypto.so" to byteArrayOf(0x7F, 0x45, 0x4C, 0x46),
                "lib/armeabi-v7a/libcrypto.so" to byteArrayOf(0x7F, 0x45, 0x4C, 0x46)
            )
        )

        val report = ApkDeepAnalyzer.analyze(
            bytes = apkBytes,
            declaredExtension = "apk"
        )

        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, report.layeredClassification.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, report.layeredClassification.structureValidation)
        assertNotNull(report.manifest)
        assertEquals("com.example.riskyapp", report.manifest?.packageName)
        assertEquals("2.4.1", report.manifest?.versionName)
        assertEquals(241L, report.manifest?.versionCode)
        assertEquals(24, report.manifest?.minSdkVersion)
        assertEquals(33, report.manifest?.targetSdkVersion)
        assertEquals(true, report.manifest?.debuggable)
        assertEquals(true, report.manifest?.testOnly)
        assertEquals(true, report.manifest?.allowBackup)
        assertEquals(true, report.manifest?.usesCleartextTraffic)
        assertEquals(2, report.dexFiles.size)
        assertTrue(report.dexFiles.all { it.validMagic && it.version == "035" })
        assertEquals(listOf("arm64-v8a", "armeabi-v7a"), report.nativeAbis)
        assertTrue(report.findings.any { it.code == "FS-APK-001" }) // debuggable
        assertTrue(report.findings.any { it.code == "FS-APK-002" }) // testOnly
        assertTrue(report.findings.any { it.code == "FS-APK-003" }) // exported component without permission
        assertTrue(report.findings.any { it.code == "FS-APK-004" }) // high-privilege permission combo
        assertTrue(report.findings.any { it.code == "FS-APK-005" }) // unsigned APK
        assertTrue(report.findings.any { it.code == "FS-APK-007" }) // cleartext traffic
        assertTrue(report.extractedIndicators.any { it.normalizedValue.contains("telemetry-drop.example") })
    }

    @Test
    fun realApksigSignedApk_verifiesSignatureAndDetectsSingleByteTampering() {
        val manifestBytes = buildBinaryManifest(
            packageName = "com.example.signedapp",
            versionName = "1.0.0",
            versionCode = 10,
            minSdk = 26,
            targetSdk = 34
        )
        val dexHeader = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00)
        val unsignedBytes = buildZipBytes(
            linkedMapOf(
                "AndroidManifest.xml" to manifestBytes,
                "classes.dex" to dexHeader
            )
        )

        val tempDir = File(context.cacheDir, "apk_sig_test_${System.nanoTime()}").apply { mkdirs() }
        val unsignedFile = File(tempDir, "unsigned.apk").apply { writeBytes(unsignedBytes) }
        val signedFile = File(tempDir, "signed.apk")
        try {
            val (privateKey, cert) = generateSelfSignedRsaCert("CN=Sentinel Unit Test")
            val signerConfig = ApkSigner.SignerConfig.Builder(
                "sentinel-test",
                privateKey,
                listOf(cert)
            ).build()
            ApkSigner.Builder(listOf(signerConfig))
                .setInputApk(unsignedFile)
                .setOutputApk(signedFile)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setMinSdkVersion(26)
                .build()
                .sign()

            val signedBytes = signedFile.readBytes()
            val verifiedReport = ApkDeepAnalyzer.analyze(
                bytes = signedBytes,
                declaredExtension = "apk"
            )
            assertEquals(SignatureStatus.VERIFIED, verifiedReport.signatureSummary.status)
            assertTrue("Expected v2 or v3 verified scheme", verifiedReport.signatureSummary.verifiedSchemes.isNotEmpty())
            assertEquals(1, verifiedReport.signatureSummary.signerSha256Digests.size)
            assertEquals(64, verifiedReport.signatureSummary.signerSha256Digests.first().length)
            assertTrue(verifiedReport.signatureSummary.caveatNote.contains("not that the app is safe", ignoreCase = true))

            // Tamper 1 byte inside classes.dex payload -> apksig MUST fail verification
            val tamperedBytes = signedBytes.copyOf()
            val nameBytes = "classes.dex".toByteArray(StandardCharsets.US_ASCII)
            val dexNameIndex = findSubsequence(tamperedBytes, nameBytes)
            assertTrue("Should locate classes.dex entry in signed APK", dexNameIndex >= 0)
            val payloadOffset = dexNameIndex + nameBytes.size + 1
            tamperedBytes[payloadOffset] = (tamperedBytes[payloadOffset].toInt() xor 0xFF).toByte()

            val tamperedReport = ApkDeepAnalyzer.analyze(
                bytes = tamperedBytes,
                declaredExtension = "apk"
            )
            assertEquals(SignatureStatus.INVALID, tamperedReport.signatureSummary.status)
            assertTrue(tamperedReport.findings.any { it.code == "FS-APK-005" })
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun plainZipRenamedApk_andValidApkRenamedZip_classifiedByRealStructureNotFilename() {
        val plainZip = buildZipBytes(mapOf("readme.txt" to "hello world".toByteArray()))
        val fakeApkReport = ApkDeepAnalyzer.analyze(
            bytes = plainZip,
            declaredExtension = "apk"
        )
        assertEquals(PackageFormat.NOT_APK, fakeApkReport.layeredClassification.packageFormat)

        val validApk = buildZipBytes(
            mapOf(
                "AndroidManifest.xml" to buildBinaryManifest("com.example.hidden"),
                "classes.dex" to byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)
            )
        )
        val disguisedReport = ApkDeepAnalyzer.analyze(
            bytes = validApk,
            declaredExtension = "zip"
        )
        assertEquals(PackageFormat.APK_STRUCTURE_VERIFIED, disguisedReport.layeredClassification.packageFormat)
        assertEquals(StructureValidationState.VERIFIED, disguisedReport.layeredClassification.structureValidation)
        assertEquals("com.example.hidden", disguisedReport.manifest?.packageName)
    }

    @Test
    fun hostileMalformedTruncatedPathTraversalZipBombAndCorruptManifest_handledSafelyWithinBounds() {
        // 1. Truncated archive
        val truncated = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00)
        val truncReport = ApkDeepAnalyzer.analyze(truncated, "apk")
        assertEquals(StructureValidationState.FAILED, truncReport.layeredClassification.structureValidation)

        // 2. Path traversal entry
        val traversalZip = buildZipBytes(
            mapOf(
                "AndroidManifest.xml" to buildBinaryManifest("com.example.traversal"),
                "classes.dex" to byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00),
                "../evil/escape.so" to byteArrayOf(0x01, 0x02)
            )
        )
        val travReport = ApkDeepAnalyzer.analyze(traversalZip, "apk")
        assertTrue(travReport.findings.any { it.code == "FS-APK-006" })

        // 3. Corrupted manifest bytes (valid ZIP structure + classes.dex, garbage manifest)
        val corruptManifestApk = buildZipBytes(
            mapOf(
                "AndroidManifest.xml" to byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x04, 0x05),
                "classes.dex" to byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)
            )
        )
        val corruptReport = ApkDeepAnalyzer.analyze(corruptManifestApk, "apk")
        assertNotNull(corruptReport.errorMessage)
        assertEquals(1, corruptReport.dexFiles.size)

        // 4. Missing classes.dex (manifest only)
        val noDexApk = buildZipBytes(
            mapOf("AndroidManifest.xml" to buildBinaryManifest("com.example.nodex"))
        )
        val noDexReport = ApkDeepAnalyzer.analyze(noDexApk, "apk")
        assertTrue(noDexReport.dexFiles.isEmpty())

        // 5. Highly compressed manifest (ZIP bomb ratio test: 2 MiB of zeros deflated tiny)
        val bombManifest = ByteArray(2 * 1024 * 1024)
        val bombApk = buildZipBytes(
            mapOf(
                "AndroidManifest.xml" to bombManifest,
                "classes.dex" to byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)
            )
        )
        val bombReport = ApkDeepAnalyzer.analyze(bombApk, "apk")
        assertNotNull("Oversized/bomb manifest must be rejected cleanly", bombReport.errorMessage)
    }

    @Test
    fun apkDeepAnalysisJson_roundTripsAndEnforces64KiBIpcLimit() {
        val hugePermissions = (1..250).map { "com.example.custom.permission.VERY_LONG_PERMISSION_NAME_$it" }
        val manifestBytes = buildBinaryManifest(
            packageName = "com.example.huge",
            permissions = hugePermissions,
            extraStrings = (1..120).map { "https://domain-$it.example/path/segment/$it" }
        )
        val apkBytes = buildZipBytes(
            mapOf(
                "AndroidManifest.xml" to manifestBytes,
                "classes.dex" to byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)
            )
        )
        val report = ApkDeepAnalyzer.analyze(apkBytes, "apk")
        val encoded = ApkDeepAnalysisJson.encodeBounded(report, maxBytes = 12 * 1024)
        assertTrue("IPC JSON must respect byte budget", encoded.toByteArray(StandardCharsets.UTF_8).size <= 12 * 1024)
        val decoded = ApkDeepAnalysisJson.decode(encoded)
        assertNotNull(decoded)
        assertEquals("com.example.huge", decoded?.manifest?.packageName)
    }

    @Test
    fun runDeepApkAnalysisUseCase_neverFallsBackInProcessOnFailureAndPersistsOnSuccess() = runBlocking {
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val dispatchers = DefaultDispatcherProvider()
            val quarantineStore = SafSampleQuarantineStore(context)
            val fileRepo = RoomFileAnalysisRepository(db, quarantineStore)
            val diagRepo = NoOpOperationRecorder

            val analysisId = "apk-iso-test-1"
            val initialRecord = FileAnalysisRecord(
                id = analysisId,
                sample = FileSample(
                    id = "sample-iso-1",
                    sha256 = "f".repeat(64),
                    sha1 = "e".repeat(40),
                    md5 = "d".repeat(32),
                    sizeBytes = 2048L,
                    detectedType = FileType.APK_ARCHIVE,
                    signatureLabel = "ZIP archive (APK candidate)",
                    magicHexPreview = "50 4B 03 04",
                    detectionConfidence = Confidence.HIGH,
                    declaredMime = "application/vnd.android.package-archive",
                    firstOriginalName = "test.apk",
                    origin = "SAF_PICKER",
                    importedAtUtcMs = clock.nowUtcMs(),
                    storedPath = "samples/fake.bin",
                    storedUntilUtcMs = clock.nowUtcMs() + 86_400_000L,
                    pinned = false
                ),
                engineVersion = "1.0.0",
                rulesetVersion = "generic-v1",
                isolationMode = IsolationMode.RESTRICTED_GENERIC,
                status = AnalysisStatus.COMPLETE,
                verdict = Verdict.NOT_FLAGGED,
                findings = emptyList(),
                checksRun = listOf("SHA-256"),
                checksNotRun = listOf("APK deep manifest"),
                limitsHit = emptyList(),
                stageTimingsMs = emptyMap(),
                startedAtUtcMs = clock.nowUtcMs(),
                completedAtUtcMs = clock.nowUtcMs() + 5L
            )
            fileRepo.saveAnalysisBundle(
                record = initialRecord,
                securityEvent = SecurityEvent(
                    id = "evt-iso-1",
                    type = "FILE_ANALYSIS_COMPLETED",
                    sourceModule = SourceModule.FILE,
                    occurredAtUtcMs = clock.nowUtcMs(),
                    lastOccurredAtUtcMs = clock.nowUtcMs(),
                    recordedAtUtcMs = clock.nowUtcMs(),
                    occurrenceCount = 1,
                    severity = Severity.INFO,
                    confidence = Confidence.HIGH,
                    summary = "Initial file check",
                    entityKind = "FILE_ANALYSIS",
                    entityRef = analysisId,
                    mode = EventMode.MANUAL,
                    alertState = AlertState.NONE,
                    dedupeKey = null
                )
            )

            // 1. Unavailable -> MUST fail without fallback
            val unavailableUseCase = RunDeepApkAnalysisUseCase(
                isolatedApkAnalyzer = object : IsolatedApkAnalyzer {
                    override suspend fun analyzeInIsolatedProcess(
                        quarantineRelativePath: String,
                        declaredFileName: String?,
                        timeoutMs: Long
                    ) = IsolatedApkAnalysisOutcome.Unavailable(
                        reasonCode = DiagnosticErrorCatalog.FS_ISOLATED_PARSER_UNAVAILABLE,
                        userMessage = "Isolated service unavailable"
                    )
                },
                fileRepository = fileRepo,
                clock = clock,
                dispatchers = dispatchers,
                operationRecorder = diagRepo
            )
            val failOutcome = unavailableUseCase(initialRecord)
            assertTrue(failOutcome is Outcome.Failure)
            val afterFail = fileRepo.observeAnalysisById(analysisId).first()
            assertEquals("Must never write deep report on unavailable service", null, afterFail?.apkDeepReport)

            // 2. Timeout -> MUST fail without fallback
            val timeoutUseCase = RunDeepApkAnalysisUseCase(
                isolatedApkAnalyzer = object : IsolatedApkAnalyzer {
                    override suspend fun analyzeInIsolatedProcess(
                        quarantineRelativePath: String,
                        declaredFileName: String?,
                        timeoutMs: Long
                    ) = IsolatedApkAnalysisOutcome.TimedOut(timeoutMs)
                },
                fileRepository = fileRepo,
                clock = clock,
                dispatchers = dispatchers,
                operationRecorder = diagRepo
            )
            assertTrue(timeoutUseCase(initialRecord) is Outcome.Failure)

            // 3. Crashed -> MUST fail without fallback
            val crashedUseCase = RunDeepApkAnalysisUseCase(
                isolatedApkAnalyzer = object : IsolatedApkAnalyzer {
                    override suspend fun analyzeInIsolatedProcess(
                        quarantineRelativePath: String,
                        declaredFileName: String?,
                        timeoutMs: Long
                    ) = IsolatedApkAnalysisOutcome.Crashed("SIGSEGV")
                },
                fileRepository = fileRepo,
                clock = clock,
                dispatchers = dispatchers,
                operationRecorder = diagRepo
            )
            assertTrue(crashedUseCase(initialRecord) is Outcome.Failure)

            // 4. Completed -> persists deep report, findings, and PACKAGE_NAME indicator cleanly
            val realDeepReport = ApkDeepAnalyzer.analyze(
                bytes = buildZipBytes(
                    mapOf(
                        "AndroidManifest.xml" to buildBinaryManifest("com.example.persisted", debuggable = true),
                        "classes.dex" to byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33, 0x35, 0x00)
                    )
                ),
                declaredExtension = "apk"
            )
            val successUseCase = RunDeepApkAnalysisUseCase(
                isolatedApkAnalyzer = object : IsolatedApkAnalyzer {
                    override suspend fun analyzeInIsolatedProcess(
                        quarantineRelativePath: String,
                        declaredFileName: String?,
                        timeoutMs: Long
                    ) = IsolatedApkAnalysisOutcome.Completed(realDeepReport)
                },
                fileRepository = fileRepo,
                clock = clock,
                dispatchers = dispatchers,
                operationRecorder = diagRepo
            )
            val successOutcome = successUseCase(initialRecord)
            assertTrue(successOutcome is Outcome.Success)
            val persisted = fileRepo.observeAnalysisById(analysisId).first()
            assertEquals("com.example.persisted", persisted?.apkDeepReport?.manifest?.packageName)
            assertEquals(IsolationMode.ISOLATED_SERVICE, persisted?.isolationMode)
            assertTrue(persisted?.findings?.any { it.code == "FS-APK-001" } == true)
            assertNotNull(db.indicatorDao().findByTypeAndValue("PACKAGE_NAME", "com.example.persisted"))
        } finally {
            db.close()
        }
    }

    // --- Test Fixture Helpers ---

    private fun buildZipBytes(entries: Map<String, ByteArray>): ByteArray {
        val baos = ByteArrayOutputStream()
        ZipOutputStream(baos).use { zos ->
            for ((name, data) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(data)
                zos.closeEntry()
            }
        }
        return baos.toByteArray()
    }

    private fun findSubsequence(haystack: ByteArray, needle: ByteArray): Int {
        outer@ for (i in 0..(haystack.size - needle.size)) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun buildBinaryManifest(
        packageName: String,
        versionName: String = "1.0",
        versionCode: Int = 1,
        minSdk: Int = 26,
        targetSdk: Int = 34,
        debuggable: Boolean = false,
        testOnly: Boolean = false,
        allowBackup: Boolean = false,
        cleartext: Boolean = false,
        permissions: List<String> = emptyList(),
        exportedActivityName: String? = null,
        extraStrings: List<String> = emptyList()
    ): ByteArray {
        val androidNs = "http://schemas.android.com/apk/res/android"
        val resourceAttrs = listOf(
            "versionCode" to 0x0101021b,
            "versionName" to 0x0101021c,
            "minSdkVersion" to 0x0101020c,
            "targetSdkVersion" to 0x01010270,
            "name" to 0x01010003,
            "debuggable" to 0x0101000f,
            "testOnly" to 0x01010272,
            "allowBackup" to 0x01010280,
            "usesCleartextTraffic" to 0x010104ec,
            "exported" to 0x01010010
        )
        val strings = mutableListOf<String>()
        resourceAttrs.forEach { strings.add(it.first) }
        fun intern(s: String): Int {
            val idx = strings.indexOf(s)
            return if (idx >= 0) idx else {
                strings.add(s)
                strings.lastIndex
            }
        }

        val nsIdx = intern(androidNs)
        val manifestTag = intern("manifest")
        val pkgAttr = intern("package")
        val pkgVal = intern(packageName)
        val verNameVal = intern(versionName)
        val usesSdkTag = intern("uses-sdk")
        val usesPermTag = intern("uses-permission")
        val appTag = intern("application")
        val actTag = intern("activity")
        val permIndices = permissions.map { intern(it) }
        val actNameIdx = exportedActivityName?.let { intern(it) }
        extraStrings.forEach { intern(it) }

        val stringPoolChunk = buildUtf8StringPoolChunk(strings)
        val resMapChunk = buildResMapChunk(resourceAttrs.map { it.second })

        val xmlChunks = ByteArrayOutputStream()
        xmlChunks.write(
            buildStartTagChunk(
                nameIdx = manifestTag,
                attrs = listOf(
                    AxmlAttr(-1, pkgAttr, pkgVal, 0x03, pkgVal),
                    AxmlAttr(nsIdx, 0, -1, 0x10, versionCode),
                    AxmlAttr(nsIdx, 1, verNameVal, 0x03, verNameVal)
                )
            )
        )
        xmlChunks.write(
            buildStartTagChunk(
                nameIdx = usesSdkTag,
                attrs = listOf(
                    AxmlAttr(nsIdx, 2, -1, 0x10, minSdk),
                    AxmlAttr(nsIdx, 3, -1, 0x10, targetSdk)
                )
            )
        )
        xmlChunks.write(buildEndTagChunk(usesSdkTag))

        for (pIdx in permIndices) {
            xmlChunks.write(
                buildStartTagChunk(
                    nameIdx = usesPermTag,
                    attrs = listOf(AxmlAttr(nsIdx, 4, pIdx, 0x03, pIdx))
                )
            )
            xmlChunks.write(buildEndTagChunk(usesPermTag))
        }

        xmlChunks.write(
            buildStartTagChunk(
                nameIdx = appTag,
                attrs = listOf(
                    AxmlAttr(nsIdx, 5, -1, 0x12, if (debuggable) -1 else 0),
                    AxmlAttr(nsIdx, 6, -1, 0x12, if (testOnly) -1 else 0),
                    AxmlAttr(nsIdx, 7, -1, 0x12, if (allowBackup) -1 else 0),
                    AxmlAttr(nsIdx, 8, -1, 0x12, if (cleartext) -1 else 0)
                )
            )
        )
        if (actNameIdx != null) {
            xmlChunks.write(
                buildStartTagChunk(
                    nameIdx = actTag,
                    attrs = listOf(
                        AxmlAttr(nsIdx, 4, actNameIdx, 0x03, actNameIdx),
                        AxmlAttr(nsIdx, 9, -1, 0x12, -1)
                    )
                )
            )
            xmlChunks.write(buildEndTagChunk(actTag))
        }
        xmlChunks.write(buildEndTagChunk(appTag))
        xmlChunks.write(buildEndTagChunk(manifestTag))

        val body = ByteArrayOutputStream().apply {
            write(stringPoolChunk)
            write(resMapChunk)
            write(xmlChunks.toByteArray())
        }.toByteArray()

        val totalSize = 8 + body.size
        val out = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        out.putShort(0x0003)
        out.putShort(8)
        out.putInt(totalSize)
        out.put(body)
        return out.array()
    }

    private data class AxmlAttr(
        val nsIdx: Int,
        val nameIdx: Int,
        val rawValueIdx: Int,
        val dataType: Int,
        val data: Int
    )

    private fun buildUtf8StringPoolChunk(strings: List<String>): ByteArray {
        val offsets = IntArray(strings.size)
        val dataBaos = ByteArrayOutputStream()
        for (i in strings.indices) {
            offsets[i] = dataBaos.size()
            val utf8 = strings[i].toByteArray(StandardCharsets.UTF_8)
            val charLen = strings[i].length
            if (charLen >= 0x80) {
                dataBaos.write(((charLen ushr 8) and 0x7F) or 0x80)
                dataBaos.write(charLen and 0xFF)
            } else {
                dataBaos.write(charLen)
            }
            if (utf8.size >= 0x80) {
                dataBaos.write(((utf8.size ushr 8) and 0x7F) or 0x80)
                dataBaos.write(utf8.size and 0xFF)
            } else {
                dataBaos.write(utf8.size)
            }
            dataBaos.write(utf8)
            dataBaos.write(0)
        }
        while (dataBaos.size() % 4 != 0) dataBaos.write(0)
        val strData = dataBaos.toByteArray()
        val headerSize = 28
        val stringsStart = headerSize + strings.size * 4
        val chunkSize = stringsStart + strData.size
        val buf = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0001)
        buf.putShort(headerSize.toShort())
        buf.putInt(chunkSize)
        buf.putInt(strings.size)
        buf.putInt(0)
        buf.putInt(0x00000100)
        buf.putInt(stringsStart)
        buf.putInt(0)
        offsets.forEach { buf.putInt(it) }
        buf.put(strData)
        return buf.array()
    }

    private fun buildResMapChunk(resIds: List<Int>): ByteArray {
        val chunkSize = 8 + resIds.size * 4
        val buf = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0180)
        buf.putShort(8)
        buf.putInt(chunkSize)
        resIds.forEach { buf.putInt(it) }
        return buf.array()
    }

    private fun buildStartTagChunk(nameIdx: Int, attrs: List<AxmlAttr>): ByteArray {
        val chunkSize = 36 + attrs.size * 20
        val buf = ByteBuffer.allocate(chunkSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0102)
        buf.putShort(16)
        buf.putInt(chunkSize)
        buf.putInt(1)
        buf.putInt(-1)
        buf.putInt(-1)
        buf.putInt(nameIdx)
        buf.putShort(20)
        buf.putShort(20)
        buf.putShort(attrs.size.toShort())
        buf.putShort(0)
        buf.putShort(0)
        buf.putShort(0)
        for (a in attrs) {
            buf.putInt(a.nsIdx)
            buf.putInt(a.nameIdx)
            buf.putInt(a.rawValueIdx)
            buf.putShort(8)
            buf.put(0)
            buf.put(a.dataType.toByte())
            buf.putInt(a.data)
        }
        return buf.array()
    }

    private fun buildEndTagChunk(nameIdx: Int): ByteArray {
        val buf = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN)
        buf.putShort(0x0103)
        buf.putShort(16)
        buf.putInt(24)
        buf.putInt(1)
        buf.putInt(-1)
        buf.putInt(-1)
        buf.putInt(nameIdx)
        return buf.array()
    }

    private fun generateSelfSignedRsaCert(cn: String): Pair<java.security.PrivateKey, X509Certificate> {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()

        val sigAlgId = derSeq(
            derOid(byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B)),
            byteArrayOf(0x05, 0x00)
        )
        val cnValue = cn.removePrefix("CN=").toByteArray(StandardCharsets.UTF_8)
        val dn = derSeq(
            derTag(
                0x31,
                derSeq(
                    derOid(byteArrayOf(0x55, 0x04, 0x03)),
                    derTag(0x0C, cnValue)
                )
            )
        )
        val validity = derSeq(
            derTag(0x17, "260101000000Z".toByteArray(StandardCharsets.US_ASCII)),
            derTag(0x17, "360101000000Z".toByteArray(StandardCharsets.US_ASCII))
        )
        val version = derTag(0xA0, derInt(BigInteger.valueOf(2)))
        val serial = derInt(BigInteger.valueOf(123456789L))
        val spki = kp.public.encoded

        val tbs = derSeq(version, serial, sigAlgId, dn, validity, dn, spki)
        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(kp.private)
        signer.update(tbs)
        val sigBytes = signer.sign()
        val sigBitString = derTag(0x03, byteArrayOf(0x00) + sigBytes)

        val certDer = derSeq(tbs, sigAlgId, sigBitString)
        val cf = CertificateFactory.getInstance("X.509")
        val x509 = cf.generateCertificate(certDer.inputStream()) as X509Certificate
        return kp.private to x509
    }

    private fun derSeq(vararg items: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream()
        items.forEach { baos.write(it) }
        return derTag(0x30, baos.toByteArray())
    }

    private fun derOid(bytes: ByteArray): ByteArray = derTag(0x06, bytes)

    private fun derInt(value: BigInteger): ByteArray = derTag(0x02, value.toByteArray())

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream()
        baos.write(tag)
        val len = content.size
        when {
            len < 128 -> baos.write(len)
            len < 256 -> {
                baos.write(0x81)
                baos.write(len)
            }
            else -> {
                baos.write(0x82)
                baos.write((len ushr 8) and 0xFF)
                baos.write(len and 0xFF)
            }
        }
        baos.write(content)
        return baos.toByteArray()
    }
}
