package com.example.sentinel.engine.file

import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.model.LimitKind
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.Severity
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.zip.DataFormatException
import java.util.zip.Inflater

/**
 * Pure-Kotlin bounded deep APK static analyzer designed to run inside Sentinel's
 * `android:isolatedProcess="true"` service (never in-process fallback).
 *
 * Performs:
 * 1. Bounded ZIP Central Directory & APK structural validation (`ApkStructureValidator`)
 * 2. Bounded `AndroidManifest.xml` extraction & pure-Kotlin Binary XML (AXML) parsing
 * 3. Bounded `classes*.dex` header/version/count inspection (never executes or loads DEX)
 * 4. Native library ABI inventory (lib/<abi> shared objects, never loads native libraries)
 * 5. Cryptographic v1/v2/v3/v4 signature verification via `apksig`
 * 6. Evidence-backed indicator extraction & conservative static findings
 */
object ApkDeepAnalyzer {

    private const val EOCD_SIGNATURE = 0x06054b50L
    private const val CD_SIGNATURE = 0x02014b50L
    private const val LFH_SIGNATURE = 0x04034b50L
    private const val MAX_EOCD_WINDOW = 65_557
    private const val MAX_MANIFEST_DECOMPRESSED_BYTES = BinaryXmlManifestParser.MAX_MANIFEST_BYTES
    private const val MAX_MANIFEST_RATIO = 100L
    private const val MAX_DEX_ENTRIES = 64

    private val HIGH_RISK_PERMISSIONS = setOf(
        "android.permission.BIND_ACCESSIBILITY_SERVICE",
        "android.permission.BIND_DEVICE_ADMIN",
        "android.permission.SYSTEM_ALERT_WINDOW",
        "android.permission.REQUEST_INSTALL_PACKAGES",
        "android.permission.RECEIVE_SMS",
        "android.permission.READ_SMS",
        "android.permission.SEND_SMS",
        "android.permission.READ_CALL_LOG",
        "android.permission.PROCESS_OUTGOING_CALLS",
        "android.permission.QUERY_ALL_PACKAGES",
        "android.permission.RECORD_AUDIO",
        "android.permission.READ_CONTACTS"
    )

    fun analyze(
        bytes: ByteArray,
        declaredExtension: String? = null
    ): ApkDeepAnalysisReport = analyze(ByteArrayByteSource(bytes), declaredExtension)

    fun analyze(
        source: SeekableByteSource,
        declaredExtension: String? = null
    ): ApkDeepAnalysisReport {
        val timings = linkedMapOf<String, Long>()
        val limitsHit = mutableListOf<LimitHit>()
        val findings = mutableListOf<FindingDraft>()

        // Stage 1: Structural validation
        val tStruct = System.nanoTime()
        val structure = ApkStructureValidator.validate(source = source, declaredExtension = declaredExtension)
        timings["APK_STRUCTURE_VALIDATION"] = elapsedMs(tStruct)

        if (structure.packageFormat == PackageFormat.NOT_APK) {
            if (structure.issues.any { it != ApkStructureIssueCode.MISSING_ANDROID_MANIFEST }) {
                findings += buildStructuralAnomalyFinding(structure)
            }
            return ApkDeepAnalysisReport(
                status = ApkDeepAnalysisStatus.NOT_APK,
                layeredClassification = structure,
                signatureSummary = ApkSignatureSummary(status = SignatureStatus.NOT_CHECKED),
                findings = findings,
                limitsHit = limitsHit,
                stageTimingsMs = timings
            )
        }

        if (structure.structureValidation == StructureValidationState.FAILED ||
            structure.structureValidation == StructureValidationState.PARTIAL
        ) {
            findings += buildStructuralAnomalyFinding(structure)
        }

        // Stage 2: Bounded Central Directory index for manifest, DEX headers, native ABIs
        val tIndex = System.nanoTime()
        val index = readBoundedArchiveIndex(source)
        timings["APK_ARCHIVE_INDEX"] = elapsedMs(tIndex)

        // Stage 3: Bounded AndroidManifest.xml extraction + AXML parsing
        var manifestSummary: ApkManifestSummary? = null
        val manifestStringSamples = mutableListOf<String>()
        var manifestErrorCode: String? = null
        var manifestErrorMsg: String? = null

        val tManifest = System.nanoTime()
        val manifestEntry = index?.manifestEntry
        if (manifestEntry != null && !manifestEntry.encrypted &&
            ApkStructureIssueCode.SUSPICIOUS_COMPRESSION_RATIO !in structure.issues
        ) {
            val manifestBytes = readEntryBounded(
                source = source,
                entry = manifestEntry,
                maxBoundaryOffset = index.cdOffset,
                maxUncompressedBytes = MAX_MANIFEST_DECOMPRESSED_BYTES
            )
            if (manifestBytes == null) {
                manifestErrorCode = "APK_MANIFEST_DECOMPRESS_FAILED"
                manifestErrorMsg = "Could not safely decompress AndroidManifest.xml within safety bounds."
            } else {
                when (val parsed = BinaryXmlManifestParser.parse(manifestBytes)) {
                    is BinaryXmlManifestParser.ParseResult.Success -> {
                        manifestSummary = parsed.manifest
                        manifestStringSamples += parsed.stringPoolSamples
                        limitsHit += parsed.limitsHit
                    }
                    is BinaryXmlManifestParser.ParseResult.Failure -> {
                        manifestErrorCode = parsed.code
                        manifestErrorMsg = parsed.reason
                    }
                }
            }
        } else if (structure.hasAndroidManifest) {
            manifestErrorCode = "APK_MANIFEST_UNREADABLE"
            manifestErrorMsg = "AndroidManifest.xml could not be parsed due to archive anomalies or encryption."
        }
        timings["APK_MANIFEST_PARSE"] = elapsedMs(tManifest)

        // Stage 4: Bounded DEX magic/version header probe (zero DEX execution/loading)
        val tDex = System.nanoTime()
        val dexFiles = index?.dexEntries?.take(MAX_DEX_ENTRIES)?.map { entry ->
            probeDexHeader(source, entry, index.cdOffset)
        } ?: emptyList()
        if ((index?.dexEntries?.size ?: 0) > MAX_DEX_ENTRIES) {
            limitsHit += LimitHit(
                kind = LimitKind.ENTRIES,
                limit = MAX_DEX_ENTRIES.toLong(),
                observed = index!!.dexEntries.size.toLong(),
                stage = "APK_DEX_INVENTORY"
            )
        }
        timings["APK_DEX_HEADER_INSPECTION"] = elapsedMs(tDex)

        val nativeAbis = index?.nativeAbis?.sorted() ?: emptyList()
        val nativeLibCount = index?.nativeLibraryCount ?: 0

        // Stage 5: Cryptographic signature verification via apksig
        val tSig = System.nanoTime()
        val sigSummary = if (structure.structureValidation != StructureValidationState.FAILED ||
            structure.hasAndroidManifest
        ) {
            ApkSignatureVerifier.verify(source)
        } else {
            ApkSignatureSummary(status = SignatureStatus.NOT_CHECKED)
        }
        timings["APK_SIGNATURE_VERIFICATION"] = elapsedMs(tSig)

        val updatedClassification = structure.copy(
            signatureStatus = sigSummary.status,
            summaryNote = buildClassificationSummary(structure, manifestSummary, dexFiles, nativeAbis, sigSummary)
        )

        // Stage 6: Static findings evaluation (purely evidence-backed)
        val tFindings = System.nanoTime()
        evaluateApkFindings(
            structure = updatedClassification,
            manifest = manifestSummary,
            dexFiles = dexFiles,
            signatureSummary = sigSummary,
            manifestErrorMsg = manifestErrorMsg,
            findings = findings
        )
        timings["APK_FINDING_EVALUATION"] = elapsedMs(tFindings)

        // Stage 7: Indicator extraction from manifest string pool + signer SHA-256 digests
        val tIocs = System.nanoTime()
        val iocs = extractApkIndicators(manifestStringSamples, sigSummary)
        timings["APK_IOC_EXTRACTION"] = elapsedMs(tIocs)

        val deepStatus = when {
            structure.structureValidation == StructureValidationState.FAILED && manifestSummary == null ->
                ApkDeepAnalysisStatus.FAILED
            limitsHit.isNotEmpty() || manifestErrorCode != null ||
                structure.structureValidation == StructureValidationState.PARTIAL ->
                ApkDeepAnalysisStatus.PARTIAL
            else -> ApkDeepAnalysisStatus.COMPLETED
        }

        return ApkDeepAnalysisReport(
            status = deepStatus,
            layeredClassification = updatedClassification,
            manifest = manifestSummary,
            dexFiles = dexFiles,
            nativeAbis = nativeAbis,
            nativeLibraryCount = nativeLibCount,
            signatureSummary = sigSummary,
            extractedIndicators = iocs,
            findings = findings,
            limitsHit = limitsHit,
            stageTimingsMs = timings,
            errorCode = manifestErrorCode,
            errorMessage = manifestErrorMsg
        )
    }

    private fun evaluateApkFindings(
        structure: LayeredFileClassification,
        manifest: ApkManifestSummary?,
        dexFiles: List<ApkDexInfo>,
        signatureSummary: ApkSignatureSummary,
        manifestErrorMsg: String?,
        findings: MutableList<FindingDraft>
    ) {
        if (manifest != null) {
            if (manifest.debuggable) {
                findings += FindingDraft(
                    code = "FS-APK-001",
                    category = FindingCategory.CAPABILITY,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "APK enables android:debuggable",
                    explanation = "This APK has android:debuggable=\"true\" in its manifest. Production release apps should disable debugging to prevent local debugger attachment and code tampering.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.HIGH,
                    params = mapOf("packageName" to (manifest.packageName ?: "unknown")),
                    evidence = listOf(
                        Evidence(EvidenceClass.OBSERVATION, "android:debuggable", "true")
                    )
                )
            }

            if (manifest.testOnly) {
                findings += FindingDraft(
                    code = "FS-APK-002",
                    category = FindingCategory.STRUCTURE,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "APK marked android:testOnly",
                    explanation = "This APK sets android:testOnly=\"true\", indicating a test or development build rather than a standard release package.",
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    evidence = listOf(Evidence(EvidenceClass.OBSERVATION, "android:testOnly", "true"))
                )
            }

            val unprotected = manifest.unprotectedExportedComponents
            if (unprotected.isNotEmpty()) {
                val sampleNames = unprotected.take(5).joinToString(", ") { "${it.kind.name.lowercase()}:${it.name}" }
                findings += FindingDraft(
                    code = "FS-APK-003",
                    category = FindingCategory.STRUCTURE,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "${unprotected.size} exported component(s) without a permission guard",
                    explanation = "Exported Android components without a required permission can be invoked by other installed apps. Launcher activities are commonly exported, while exported services, receivers, or providers warrant closer review.",
                    severity = if (unprotected.any { it.kind != ApkComponentKind.ACTIVITY }) Severity.MEDIUM else Severity.INFO,
                    confidence = Confidence.HIGH,
                    params = mapOf("count" to unprotected.size.toString()),
                    evidence = listOf(
                        Evidence(EvidenceClass.OBSERVATION, "Exported components", sampleNames)
                    )
                )
            }

            val riskyPerms = manifest.requestedPermissions.filter { it in HIGH_RISK_PERMISSIONS }
            val hasOverlayAndAccessibility =
                "android.permission.SYSTEM_ALERT_WINDOW" in riskyPerms &&
                    "android.permission.BIND_ACCESSIBILITY_SERVICE" in riskyPerms
            val hasInstallAndSms =
                "android.permission.REQUEST_INSTALL_PACKAGES" in riskyPerms &&
                    ("android.permission.RECEIVE_SMS" in riskyPerms || "android.permission.READ_SMS" in riskyPerms)
            if (hasOverlayAndAccessibility || hasInstallAndSms) {
                findings += FindingDraft(
                    code = "FS-APK-004",
                    category = FindingCategory.CAPABILITY,
                    evidenceClass = EvidenceClass.HEURISTIC,
                    title = "High-privilege permission combination declared",
                    explanation = "The manifest requests a combination of sensitive permissions commonly abused for overlay/accessibility control or SMS-assisted side-loading. Confirm this matches the app's stated purpose before installing.",
                    severity = Severity.HIGH,
                    confidence = Confidence.MEDIUM,
                    evidence = listOf(
                        Evidence(EvidenceClass.HEURISTIC, "Matched permissions", riskyPerms.joinToString(", "))
                    )
                )
            } else if (riskyPerms.size >= 3) {
                findings += FindingDraft(
                    code = "FS-APK-004",
                    category = FindingCategory.CAPABILITY,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "Requests ${riskyPerms.size} sensitive Android permissions",
                    explanation = "This APK requests multiple sensitive system or privacy permissions. Review whether every requested permission is necessary for the app.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.MEDIUM,
                    evidence = listOf(
                        Evidence(EvidenceClass.OBSERVATION, "Sensitive permissions", riskyPerms.joinToString(", "))
                    )
                )
            }

            if (manifest.usesCleartextTraffic == true) {
                findings += FindingDraft(
                    code = "FS-APK-007",
                    category = FindingCategory.STRUCTURE,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "Allows unencrypted cleartext network traffic",
                    explanation = "This APK sets android:usesCleartextTraffic=\"true\", allowing plain HTTP connections without TLS encryption.",
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    evidence = listOf(Evidence(EvidenceClass.OBSERVATION, "usesCleartextTraffic", "true"))
                )
            }
        } else if (manifestErrorMsg != null && findings.none { it.code == "FS-APK-006" }) {
            findings += FindingDraft(
                code = "FS-APK-006",
                category = FindingCategory.STRUCTURE,
                evidenceClass = EvidenceClass.OBSERVATION,
                title = "Binary AndroidManifest.xml could not be parsed",
                explanation = manifestErrorMsg,
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                evidence = listOf(Evidence(EvidenceClass.OBSERVATION, "Manifest error", manifestErrorMsg))
            )
        }

        if (dexFiles.isEmpty() && structure.hasAndroidManifest) {
            findings += FindingDraft(
                code = "FS-APK-007",
                category = FindingCategory.STRUCTURE,
                evidenceClass = EvidenceClass.OBSERVATION,
                title = "APK contains no root classes.dex bytecode",
                explanation = "No root classes*.dex files were found. This can occur in resource-only split APKs or malformed packages.",
                severity = Severity.INFO,
                confidence = Confidence.HIGH,
                evidence = listOf(Evidence(EvidenceClass.OBSERVATION, "DEX count", "0"))
            )
        } else if (dexFiles.any { !it.validMagic }) {
            findings += FindingDraft(
                code = "FS-APK-006",
                category = FindingCategory.STRUCTURE,
                evidenceClass = EvidenceClass.OBSERVATION,
                title = "One or more classes*.dex entries have invalid DEX headers",
                explanation = "A root DEX entry did not begin with a valid Dalvik/ART 'dex\\n' header signature.",
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                evidence = listOf(
                    Evidence(
                        EvidenceClass.OBSERVATION,
                        "Invalid DEX entries",
                        dexFiles.filter { !it.validMagic }.joinToString(", ") { it.entryName }
                    )
                )
            )
        }

        when (signatureSummary.status) {
            SignatureStatus.INVALID -> {
                findings += FindingDraft(
                    code = "FS-APK-005",
                    category = FindingCategory.IDENTITY,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "APK cryptographic signature verification failed",
                    explanation = "Cryptographic APK signature verification detected an invalid, tampered, or mismatched signature. Do not install an APK whose signature fails verification.",
                    severity = Severity.HIGH,
                    confidence = Confidence.HIGH,
                    evidence = listOf(
                        Evidence(
                            EvidenceClass.OBSERVATION,
                            "apksig errors",
                            signatureSummary.errors.firstOrNull() ?: "Signature verification failed"
                        )
                    )
                )
            }
            SignatureStatus.UNSIGNED_OR_UNKNOWN -> {
                findings += FindingDraft(
                    code = "FS-APK-005",
                    category = FindingCategory.IDENTITY,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    title = "APK is unsigned or uses an unrecognized signature format",
                    explanation = "No valid Android v1/v2/v3/v4 signature was verified. Standard Android devices reject unsigned APKs during installation.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.HIGH,
                    evidence = listOf(
                        Evidence(EvidenceClass.OBSERVATION, "Signature status", "Unsigned or unknown")
                    )
                )
            }
            else -> Unit
        }
    }

    private fun buildStructuralAnomalyFinding(structure: LayeredFileClassification): FindingDraft {
        val highSeverity = structure.issues.any {
            it == ApkStructureIssueCode.PATH_TRAVERSAL_ENTRY ||
                it == ApkStructureIssueCode.SYMLINK_ENTRY ||
                it == ApkStructureIssueCode.OVERLAPPING_ENTRIES ||
                it == ApkStructureIssueCode.SUSPICIOUS_COMPRESSION_RATIO ||
                it == ApkStructureIssueCode.DUPLICATE_CRITICAL_ENTRY
        }
        return FindingDraft(
            code = "FS-APK-006",
            category = FindingCategory.STRUCTURE,
            evidenceClass = EvidenceClass.OBSERVATION,
            title = if (highSeverity) {
                "Suspicious ZIP/APK structural anomaly detected"
            } else {
                "APK archive structure failed verification"
            },
            explanation = structure.summaryNote ?: "Structural validation reported issues: ${structure.issues.joinToString(", ")}.",
            severity = if (highSeverity) Severity.HIGH else Severity.MEDIUM,
            confidence = Confidence.HIGH,
            evidence = listOf(
                Evidence(
                    EvidenceClass.OBSERVATION,
                    "Structural issues",
                    structure.issues.joinToString(", ") { it.name }
                )
            )
        )
    }

    private fun extractApkIndicators(
        manifestStrings: List<String>,
        signatureSummary: ApkSignatureSummary
    ): List<ExtractedIoc> {
        val out = linkedMapOf<Pair<ExtractedIocType, String>, ExtractedIoc>()
        for (digest in signatureSummary.signerSha256Digests) {
            val norm = digest.lowercase()
            out[ExtractedIocType.SHA256 to norm] = ExtractedIoc(
                type = ExtractedIocType.SHA256,
                value = norm,
                normalizedValue = norm,
                sourceOffset = -1L
            )
        }
        if (manifestStrings.isNotEmpty()) {
            val candidates = manifestStrings
                .asSequence()
                .filter { it.length in 4..256 }
                .filter { it.contains("://") || it.contains('.') }
                .take(512)
                .mapIndexed { idx, s ->
                    ExtractedString(
                        offset = idx.toLong(),
                        value = s,
                        encoding = StringEncoding.ASCII
                    )
                }
                .toList()
            if (candidates.isNotEmpty()) {
                val extracted = IocExtractor.extract(candidates, maxIocs = 64)
                for (ioc in extracted.iocs) {
                    if (ioc.type == ExtractedIocType.URL ||
                        ioc.type == ExtractedIocType.DOMAIN ||
                        ioc.type == ExtractedIocType.IPV4
                    ) {
                        // Skip standard Android XML namespace / permission prefixes
                        if (ioc.normalizedValue.startsWith("android.") ||
                            ioc.normalizedValue == "schemas.android.com"
                        ) {
                            continue
                        }
                        val key = ioc.type to ioc.normalizedValue
                        if (!out.containsKey(key)) {
                            out[key] = ioc.copy(sourceOffset = -1L)
                        }
                    }
                }
            }
        }
        return out.values.take(64)
    }

    private fun buildClassificationSummary(
        structure: LayeredFileClassification,
        manifest: ApkManifestSummary?,
        dexFiles: List<ApkDexInfo>,
        nativeAbis: List<String>,
        sigSummary: ApkSignatureSummary
    ): String = buildString {
        if (structure.structureValidation == StructureValidationState.VERIFIED) {
            append("Verified APK container structure")
            manifest?.packageName?.let { append(" ($it)") }
            append(" · ${dexFiles.size} DEX file(s)")
            if (nativeAbis.isNotEmpty()) append(" · ABIs: ${nativeAbis.joinToString(", ")}")
            append(" · Signature: ")
            append(
                when (sigSummary.status) {
                    SignatureStatus.VERIFIED -> "verified (${sigSummary.verifiedSchemes.joinToString("/")})"
                    SignatureStatus.INVALID -> "invalid"
                    SignatureStatus.UNSIGNED_OR_UNKNOWN -> "unsigned or unknown"
                    SignatureStatus.NOT_CHECKED -> "not checked"
                }
            )
            append('.')
        } else {
            append(structure.summaryNote ?: "APK structural validation did not complete cleanly.")
        }
    }

    private data class ZipEntryMeta(
        val name: String,
        val method: Int,
        val compressedSize: Long,
        val uncompressedSize: Long,
        val localHeaderOffset: Long,
        val encrypted: Boolean
    )

    private data class BoundedArchiveIndex(
        val cdOffset: Long,
        val manifestEntry: ZipEntryMeta?,
        val dexEntries: List<ZipEntryMeta>,
        val nativeAbis: Set<String>,
        val nativeLibraryCount: Int
    )

    private fun readBoundedArchiveIndex(source: SeekableByteSource): BoundedArchiveIndex? {
        val fileSize = source.sizeBytes
        if (fileSize < 22L) return null
        val tailLen = minOf(fileSize, MAX_EOCD_WINDOW.toLong()).toInt()
        val tailStart = fileSize - tailLen.toLong()
        val tail = ByteArray(tailLen)
        val tailRead = source.readAt(tailStart, tail, 0, tailLen)
        if (tailRead < 22) return null

        var eocdPos = -1
        for (pos in (tailRead - 22) downTo 0) {
            if (readUInt32LE(tail, pos) == EOCD_SIGNATURE) {
                val commentLen = readUInt16LE(tail, pos + 20)
                if (pos + 22 + commentLen <= tailRead) {
                    eocdPos = pos
                    break
                }
            }
        }
        if (eocdPos < 0) return null

        val eocdFileOffset = tailStart + eocdPos.toLong()
        val totalEntries = readUInt16LE(tail, eocdPos + 10)
        val cdSize = readUInt32LE(tail, eocdPos + 12)
        val cdOffset = readUInt32LE(tail, eocdPos + 16)
        if (totalEntries > ApkStructureValidator.DEFAULT_MAX_ENTRIES ||
            cdSize > ApkStructureValidator.DEFAULT_MAX_CENTRAL_DIR_BYTES.toLong() ||
            cdOffset < 0L || cdOffset + cdSize > eocdFileOffset
        ) {
            return null
        }

        val cdBytes = ByteArray(cdSize.toInt())
        if (source.readAt(cdOffset, cdBytes, 0, cdBytes.size) != cdBytes.size) return null

        var cursor = 0
        var parsed = 0
        var manifestEntry: ZipEntryMeta? = null
        val dexEntries = mutableListOf<ZipEntryMeta>()
        val nativeAbis = linkedSetOf<String>()
        var nativeLibCount = 0

        while (cursor + 46 <= cdBytes.size && parsed < totalEntries) {
            if (readUInt32LE(cdBytes, cursor) != CD_SIGNATURE) break
            val flags = readUInt16LE(cdBytes, cursor + 8)
            val method = readUInt16LE(cdBytes, cursor + 10)
            val compSize = readUInt32LE(cdBytes, cursor + 20)
            val uncompSize = readUInt32LE(cdBytes, cursor + 24)
            val nameLen = readUInt16LE(cdBytes, cursor + 28)
            val extraLen = readUInt16LE(cdBytes, cursor + 30)
            val commentLen = readUInt16LE(cdBytes, cursor + 32)
            val localOffset = readUInt32LE(cdBytes, cursor + 42)
            val next = cursor + 46 + nameLen + extraLen + commentLen
            if (next > cdBytes.size) break

            val name = String(
                cdBytes,
                cursor + 46,
                nameLen,
                if ((flags and 0x0800) != 0) StandardCharsets.UTF_8 else StandardCharsets.ISO_8859_1
            )
            if (ApkStructureValidator.isSafeEntryPath(name)) {
                when {
                    name == "AndroidManifest.xml" && manifestEntry == null -> {
                        manifestEntry = ZipEntryMeta(
                            name = name,
                            method = method,
                            compressedSize = compSize,
                            uncompressedSize = uncompSize,
                            localHeaderOffset = localOffset,
                            encrypted = (flags and 0x0001) != 0
                        )
                    }
                    isRootDexEntry(name) -> {
                        dexEntries += ZipEntryMeta(
                            name = name,
                            method = method,
                            compressedSize = compSize,
                            uncompressedSize = uncompSize,
                            localHeaderOffset = localOffset,
                            encrypted = (flags and 0x0001) != 0
                        )
                    }
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        val segments = name.split('/')
                        if (segments.size >= 3 && segments[1].isNotBlank()) {
                            nativeAbis += segments[1]
                            nativeLibCount++
                        }
                    }
                }
            }
            parsed++
            cursor = next
        }

        return BoundedArchiveIndex(
            cdOffset = cdOffset,
            manifestEntry = manifestEntry,
            dexEntries = dexEntries,
            nativeAbis = nativeAbis,
            nativeLibraryCount = nativeLibCount
        )
    }

    private fun probeDexHeader(
        source: SeekableByteSource,
        entry: ZipEntryMeta,
        maxBoundaryOffset: Long
    ): ApkDexInfo {
        if (entry.encrypted) {
            return ApkDexInfo(entry.name, null, entry.uncompressedSize, validMagic = false)
        }
        val header = readEntryPrefix(source, entry, maxBoundaryOffset, 8)
        if (header == null || header.size < 8) {
            return ApkDexInfo(entry.name, null, entry.uncompressedSize, validMagic = false)
        }
        val valid = header[0] == 'd'.code.toByte() &&
            header[1] == 'e'.code.toByte() &&
            header[2] == 'x'.code.toByte() &&
            header[3] == '\n'.code.toByte() &&
            header[7] == 0.toByte() &&
            (4..6).all { idx -> header[idx].toInt().toChar().isDigit() }
        val version = if (valid) String(header, 4, 3, StandardCharsets.US_ASCII) else null
        return ApkDexInfo(
            entryName = entry.name,
            version = version,
            uncompressedSizeBytes = entry.uncompressedSize,
            validMagic = valid
        )
    }

    private fun readEntryPrefix(
        source: SeekableByteSource,
        entry: ZipEntryMeta,
        maxBoundaryOffset: Long,
        prefixLen: Int
    ): ByteArray? {
        val dataOffset = resolveEntryDataOffset(source, entry.localHeaderOffset, maxBoundaryOffset) ?: return null
        return when (entry.method) {
            0 -> {
                val len = minOf(prefixLen.toLong(), maxBoundaryOffset - dataOffset).toInt()
                if (len <= 0) return null
                val out = ByteArray(len)
                val read = source.readAt(dataOffset, out, 0, len)
                if (read <= 0) null else out.copyOf(read)
            }
            8 -> {
                val compLen = minOf(
                    entry.compressedSize.coerceAtLeast(0L),
                    minOf(8_192L, maxBoundaryOffset - dataOffset)
                ).toInt()
                if (compLen <= 0) return null
                val comp = ByteArray(compLen)
                val read = source.readAt(dataOffset, comp, 0, compLen)
                if (read <= 0) return null
                val out = ByteArray(prefixLen)
                val inflater = Inflater(true)
                try {
                    inflater.setInput(comp, 0, read)
                    val inflated = inflater.inflate(out, 0, prefixLen)
                    if (inflated <= 0) null else out.copyOf(inflated)
                } catch (_: DataFormatException) {
                    null
                } finally {
                    inflater.end()
                }
            }
            else -> null
        }
    }

    private fun readEntryBounded(
        source: SeekableByteSource,
        entry: ZipEntryMeta,
        maxBoundaryOffset: Long,
        maxUncompressedBytes: Int
    ): ByteArray? {
        val dataOffset = resolveEntryDataOffset(source, entry.localHeaderOffset, maxBoundaryOffset) ?: return null
        if (entry.uncompressedSize > maxUncompressedBytes.toLong()) return null

        return when (entry.method) {
            0 -> {
                val len = entry.uncompressedSize.toInt()
                if (len <= 0 || dataOffset + len.toLong() > maxBoundaryOffset) return null
                val out = ByteArray(len)
                val read = source.readAt(dataOffset, out, 0, len)
                if (read == len) out else null
            }
            8 -> {
                val compLen = entry.compressedSize
                if (compLen <= 0L || compLen > maxUncompressedBytes.toLong() || dataOffset + compLen > maxBoundaryOffset) {
                    return null
                }
                val comp = ByteArray(compLen.toInt())
                if (source.readAt(dataOffset, comp, 0, comp.size) != comp.size) return null
                val inflater = Inflater(true)
                val baos = ByteArrayOutputStream(minOf(entry.uncompressedSize.toInt().coerceAtLeast(256), 65_536))
                val chunk = ByteArray(8_192)
                var totalOut = 0L
                try {
                    inflater.setInput(comp)
                    while (!inflater.finished()) {
                        val n = inflater.inflate(chunk)
                        if (n == 0) {
                            if (inflater.needsInput() || inflater.needsDictionary()) break
                        } else {
                            totalOut += n.toLong()
                            if (totalOut > maxUncompressedBytes.toLong()) return null
                            if (totalOut >= 1_048_576L && (totalOut / compLen) > MAX_MANIFEST_RATIO) return null
                            baos.write(chunk, 0, n)
                        }
                    }
                    baos.toByteArray()
                } catch (_: DataFormatException) {
                    null
                } finally {
                    inflater.end()
                }
            }
            else -> null
        }
    }

    private fun resolveEntryDataOffset(
        source: SeekableByteSource,
        localHeaderOffset: Long,
        maxBoundaryOffset: Long
    ): Long? {
        if (localHeaderOffset < 0L || localHeaderOffset + 30L > maxBoundaryOffset) return null
        val lfh = ByteArray(30)
        if (source.readAt(localHeaderOffset, lfh, 0, 30) != 30) return null
        if (readUInt32LE(lfh, 0) != LFH_SIGNATURE) return null
        val nameLen = readUInt16LE(lfh, 26)
        val extraLen = readUInt16LE(lfh, 28)
        val dataOffset = localHeaderOffset + 30L + nameLen.toLong() + extraLen.toLong()
        return if (dataOffset in 0L until maxBoundaryOffset) dataOffset else null
    }

    private fun isRootDexEntry(name: String): Boolean {
        if (name == "classes.dex") return true
        if (!name.startsWith("classes") || !name.endsWith(".dex") || name.contains('/')) return false
        val middle = name.removePrefix("classes").removeSuffix(".dex")
        return middle.isNotEmpty() && middle.all { it.isDigit() }
    }

    private fun elapsedMs(startNanos: Long): Long =
        ((System.nanoTime() - startNanos).coerceAtLeast(0L)) / 1_000_000L

    private fun readUInt16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readUInt32LE(buf: ByteArray, offset: Int): Long =
        (buf[offset].toLong() and 0xFFL) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 8) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 3].toLong() and 0xFFL) shl 24)
}
