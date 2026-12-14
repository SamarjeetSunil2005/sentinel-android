package com.example.sentinel.engine.file

import com.example.sentinel.engine.assess.VerdictPolicy
import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.Verdict

data class GenericFileAnalysisResult(
    val detection: FileTypeDetection,
    val status: AnalysisStatus,
    val verdict: Verdict,
    val isolationMode: IsolationMode,
    val findings: List<FindingDraft>,
    val checksRun: List<String>,
    val checksNotRun: List<String>,
    val limitsHit: List<LimitHit>,
    val stageTimingsMs: Map<String, Long> = emptyMap(),
    val layeredClassification: LayeredFileClassification = LayeredFileClassification.fromGenericScan(
        detectedType = detection.detectedType,
        originalFileName = null,
        declaredMime = null
    )
)

/**
 * Phase 1 Restricted Generic file analyzer (Audit C-04 compliant).
 * Performs only bounded magic-byte identification, declared extension/MIME mismatch checks,
 * and empty/size metadata verification. Deep format parsers are explicitly marked as NOT RUN
 * until Phase 3 isolated-process PoC-0.2 passes.
 */
object GenericFileAnalyzer {

    fun analyze(
        originalFileName: String?,
        declaredMime: String?,
        sizeBytes: Long,
        headerBytes: ByteArray,
        limitsHit: List<LimitHit> = emptyList()
    ): GenericFileAnalysisResult {
        val magicStart = System.nanoTime()
        val detection = MagicByteDetector.detect(headerBytes, sizeBytes)
        val layeredClassification = LayeredFileClassification.fromGenericScan(
            detectedType = detection.detectedType,
            originalFileName = originalFileName,
            declaredMime = declaredMime
        )
        val magicDurationMs = ((System.nanoTime() - magicStart).coerceAtLeast(0L)) / 1_000_000L

        val findings = mutableListOf<FindingDraft>()

        val compareStart = System.nanoTime()
        val mismatchFinding = evaluateMismatch(
            originalFileName = originalFileName,
            declaredMime = declaredMime,
            detection = detection
        )
        val compareDurationMs = ((System.nanoTime() - compareStart).coerceAtLeast(0L)) / 1_000_000L

        val evalStart = System.nanoTime()
        if (sizeBytes == 0L) {
            findings += FindingDraft(
                code = "FS-GEN-006",
                category = FindingCategory.STRUCTURE,
                evidenceClass = EvidenceClass.OBSERVATION,
                title = "Empty file (0 bytes)",
                explanation = "The selected file contains zero bytes. Standard cryptographic digests were computed for the empty byte sequence.",
                severity = Severity.INFO,
                confidence = Confidence.HIGH,
                params = mapOf("sizeBytes" to "0"),
                evidence = listOf(
                    Evidence(
                        evidenceClass = EvidenceClass.OBSERVATION,
                        label = "File size",
                        value = "0 bytes"
                    )
                )
            )
        }
        mismatchFinding?.let { findings += it }
        val evalDurationMs = ((System.nanoTime() - evalStart).coerceAtLeast(0L)) / 1_000_000L

        val checksRun = listOf(
            "SAF bounded stream import to private quarantine",
            "Single-pass cryptographic hashing (SHA-256, SHA-1, MD5)",
            "Magic-byte content type identification (first 8 KiB)",
            "Declared extension & MIME vs detected content comparison"
        )

        val checksNotRun = buildList {
            if (layeredClassification.packageFormat == PackageFormat.APK_CANDIDATE) {
                add("APK structural validation (ZIP central directory & binary AndroidManifest.xml — requires isolated-process PoC-0.2)")
                add("APK cryptographic signature verification (requires isolated signature verifier PoC-0.6)")
            }
            add("Deep structural format parsing (APK/ZIP/PDF/EXIF/PE/ELF — requires isolated-process PoC-0.2; never executed in-process)")
            add("Bounded string, entropy & hex inspection (available on-demand in File Workbench)")
            add("Malware execution or dynamic behavior analysis (SENTINEL never executes files)")
            add("External threat intelligence lookups (offline-first default; opt-in providers not configured)")
        }

        val verdictStart = System.nanoTime()
        val status = if (limitsHit.isNotEmpty()) AnalysisStatus.PARTIAL_LIMIT_HIT else AnalysisStatus.COMPLETE
        val verdict = VerdictPolicy.evaluate(findings = findings, analysisStatus = status)
        val verdictDurationMs = ((System.nanoTime() - verdictStart).coerceAtLeast(0L)) / 1_000_000L

        return GenericFileAnalysisResult(
            detection = detection,
            status = status,
            verdict = verdict,
            isolationMode = IsolationMode.RESTRICTED_GENERIC,
            findings = findings,
            checksRun = checksRun,
            checksNotRun = checksNotRun,
            limitsHit = limitsHit,
            stageTimingsMs = linkedMapOf(
                "MAGIC_BYTE_IDENTIFICATION" to magicDurationMs,
                "DECLARED_TYPE_COMPARISON" to compareDurationMs,
                "FINDING_EVALUATION" to evalDurationMs,
                "VERDICT_CALCULATION" to verdictDurationMs
            ),
            layeredClassification = layeredClassification
        )
    }

    internal fun extractExtension(fileName: String?): String? {
        if (fileName.isNullOrBlank()) return null
        val clean = fileName.trim().substringAfterLast('/').substringAfterLast('\\')
        val dotIdx = clean.lastIndexOf('.')
        if (dotIdx <= 0 || dotIdx == clean.lastIndex) return null
        val ext = clean.substring(dotIdx + 1).lowercase()
        return if (ext.length in 1..12 && ext.all { it.isLetterOrDigit() }) ext else null
    }

    private fun evaluateMismatch(
        originalFileName: String?,
        declaredMime: String?,
        detection: FileTypeDetection
    ): FindingDraft? {
        val detected = detection.detectedType
        if (detected == FileType.EMPTY || detected == FileType.UNKNOWN_BINARY) return null

        val extension = extractExtension(originalFileName)
        val extensionMismatch = extension != null &&
            detected.expectedExtensions.isNotEmpty() &&
            extension !in detected.expectedExtensions

        val normalizedMime = declaredMime?.trim()?.lowercase()?.takeIf {
            it.isNotEmpty() && it != "application/octet-stream" && it != "*/*"
        }
        val mimeMismatch = normalizedMime != null &&
            detected.expectedMimePrefixes.isNotEmpty() &&
            detected.expectedMimePrefixes.none { prefix ->
                if (prefix.endsWith("/")) normalizedMime.startsWith(prefix)
                else normalizedMime == prefix || normalizedMime.startsWith(prefix)
            }

        if (!extensionMismatch && !mimeMismatch) return null

        val evidenceList = mutableListOf<Evidence>()
        evidenceList += Evidence(
            evidenceClass = EvidenceClass.HEURISTIC,
            label = "Detected type",
            value = "${detected.displayName} (${detection.signatureLabel})"
        )
        if (extensionMismatch) {
            evidenceList += Evidence(
                evidenceClass = EvidenceClass.HEURISTIC,
                label = "Declared extension",
                value = ".$extension"
            )
        }
        if (mimeMismatch) {
            evidenceList += Evidence(
                evidenceClass = EvidenceClass.HEURISTIC,
                label = "Declared MIME",
                value = normalizedMime
            )
        }

        val isExecutableDisguise = detected.family == "EXECUTABLE" &&
            extension != null && extension in setOf("pdf", "doc", "docx", "jpg", "jpeg", "png", "txt", "mp3", "mp4")

        val severity = if (isExecutableDisguise) Severity.MEDIUM else Severity.LOW
        val explanation = buildString {
            append("Content magic bytes identify this file as ${detected.displayName}, ")
            if (extensionMismatch) {
                append("which conflicts with the filename extension '.$extension'")
                if (mimeMismatch) append(" and declared MIME '$normalizedMime'")
            } else {
                append("which conflicts with the declared MIME '$normalizedMime'")
            }
            append(". Extension or MIME mismatches can occur from accidental renaming or deliberate masquerading.")
        }

        return FindingDraft(
            code = "FS-GEN-001",
            category = FindingCategory.STRUCTURE,
            evidenceClass = EvidenceClass.HEURISTIC,
            title = if (isExecutableDisguise) {
                "Executable content disguised with non-executable extension"
            } else {
                "Declared file type disagrees with content signature"
            },
            explanation = explanation,
            severity = severity,
            confidence = detection.confidence,
            params = buildMap {
                put("detectedType", detected.name)
                if (extension != null) put("extension", extension)
                if (normalizedMime != null) put("declaredMime", normalizedMime)
            },
            evidence = evidenceList
        )
    }
}
