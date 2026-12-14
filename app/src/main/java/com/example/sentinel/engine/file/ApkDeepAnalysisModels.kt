package com.example.sentinel.engine.file

import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.model.LimitKind
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.Severity

enum class ApkComponentKind {
    ACTIVITY,
    SERVICE,
    RECEIVER,
    PROVIDER
}

data class ApkComponentInfo(
    val kind: ApkComponentKind,
    val name: String,
    val exported: Boolean,
    val explicitlyExported: Boolean?,
    val hasIntentFilter: Boolean,
    val permission: String?
) {
    val isUnprotectedExported: Boolean
        get() = exported && permission.isNullOrBlank()
}

data class ApkManifestSummary(
    val packageName: String?,
    val versionCode: Long?,
    val versionName: String?,
    val minSdkVersion: Int?,
    val targetSdkVersion: Int?,
    val applicationLabel: String?,
    val sharedUserId: String?,
    val debuggable: Boolean,
    val testOnly: Boolean,
    val allowBackup: Boolean?,
    val usesCleartextTraffic: Boolean?,
    val requestedPermissions: List<String>,
    val components: List<ApkComponentInfo>,
    val intentFilterActions: List<String> = emptyList()
) {
    val exportedComponents: List<ApkComponentInfo>
        get() = components.filter { it.exported }

    val unprotectedExportedComponents: List<ApkComponentInfo>
        get() = components.filter { it.isUnprotectedExported }
}

data class ApkDexInfo(
    val entryName: String,
    val version: String?,
    val uncompressedSizeBytes: Long,
    val validMagic: Boolean
)

data class ApkSignatureSummary(
    val status: SignatureStatus,
    val verifiedSchemes: List<String> = emptyList(),
    val signerSha256Digests: List<String> = emptyList(),
    val signerSubjects: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val caveatNote: String = SIGNATURE_HONESTY_CAVEAT
) {
    companion object {
        const val SIGNATURE_HONESTY_CAVEAT =
            "A valid signature confirms package integrity and signer consistency, not that the app is safe or benign."
    }
}

enum class ApkDeepAnalysisStatus {
    COMPLETED,
    PARTIAL,
    FAILED,
    NOT_APK,
    ISOLATED_PROCESS_UNAVAILABLE,
    ISOLATED_PROCESS_TIMED_OUT,
    ISOLATED_PROCESS_CRASHED
}

data class ApkDeepAnalysisReport(
    val status: ApkDeepAnalysisStatus,
    val layeredClassification: LayeredFileClassification,
    val manifest: ApkManifestSummary? = null,
    val dexFiles: List<ApkDexInfo> = emptyList(),
    val nativeAbis: List<String> = emptyList(),
    val nativeLibraryCount: Int = 0,
    val signatureSummary: ApkSignatureSummary = ApkSignatureSummary(status = SignatureStatus.NOT_CHECKED),
    val extractedIndicators: List<ExtractedIoc> = emptyList(),
    val findings: List<FindingDraft> = emptyList(),
    val limitsHit: List<LimitHit> = emptyList(),
    val stageTimingsMs: Map<String, Long> = emptyMap(),
    val errorCode: String? = null,
    val errorMessage: String? = null,
    val truncatedForIpc: Boolean = false
)

/**
 * Pure-Kotlin bounded JSON codec for ApkDeepAnalysisReport so reports can safely cross
 * the isolated-process Binder boundary (<= 64 KiB cap) and persist inside Room report_json
 * with zero android.* dependencies.
 */
object ApkDeepAnalysisJson {

    const val MAX_IPC_JSON_BYTES = 56 * 1024 // Leave comfortable headroom below 64 KiB Binder cap

    fun encodeBounded(report: ApkDeepAnalysisReport, maxBytes: Int = MAX_IPC_JSON_BYTES): String {
        val full = encode(report)
        if (full.toByteArray(Charsets.UTF_8).size <= maxBytes) return full

        // Progressive truncation for oversized APKs while recording an explicit LimitHit
        val truncatedManifest = report.manifest?.copy(
            requestedPermissions = report.manifest.requestedPermissions.take(64),
            components = report.manifest.components.take(48),
            intentFilterActions = report.manifest.intentFilterActions.take(24)
        )
        val trimmed = report.copy(
            manifest = truncatedManifest,
            dexFiles = report.dexFiles.take(16),
            extractedIndicators = report.extractedIndicators.take(24),
            findings = report.findings.take(20),
            signatureSummary = report.signatureSummary.copy(
                warnings = report.signatureSummary.warnings.take(6),
                errors = report.signatureSummary.errors.take(6)
            ),
            limitsHit = (report.limitsHit + LimitHit(
                kind = LimitKind.OUTPUT_SIZE,
                limit = maxBytes.toLong(),
                observed = full.toByteArray(Charsets.UTF_8).size.toLong(),
                stage = "ISOLATED_IPC_RESPONSE"
            )).distinctBy { it.stage to it.kind },
            truncatedForIpc = true
        )
        val trimmedJson = encode(trimmed)
        if (trimmedJson.toByteArray(Charsets.UTF_8).size <= maxBytes) return trimmedJson

        // Final hard fallback keeping core metadata + summary findings
        val minimal = trimmed.copy(
            manifest = truncatedManifest?.copy(
                requestedPermissions = truncatedManifest.requestedPermissions.take(20),
                components = truncatedManifest.components.take(12),
                intentFilterActions = emptyList()
            ),
            extractedIndicators = trimmed.extractedIndicators.take(8),
            findings = trimmed.findings.take(8)
        )
        return encode(minimal)
    }

    fun encode(report: ApkDeepAnalysisReport): String = CanonicalJson.encodeObject(toMap(report))

    fun toMap(report: ApkDeepAnalysisReport): Map<String, Any?> = linkedMapOf(
        "status" to report.status.name,
        "truncatedForIpc" to report.truncatedForIpc,
        "errorCode" to report.errorCode,
        "errorMessage" to report.errorMessage,
        "nativeAbis" to report.nativeAbis,
        "nativeLibraryCount" to report.nativeLibraryCount,
        "stageTimingsMs" to report.stageTimingsMs,
        "layeredClassification" to linkedMapOf(
            "containerFormat" to report.layeredClassification.containerFormat.name,
            "declaredExtension" to report.layeredClassification.declaredExtension,
            "packageFormat" to report.layeredClassification.packageFormat.name,
            "structureValidation" to report.layeredClassification.structureValidation.name,
            "signatureStatus" to report.layeredClassification.signatureStatus.name,
            "entryCount" to report.layeredClassification.entryCount,
            "dexEntryCount" to report.layeredClassification.dexEntryCount,
            "hasAndroidManifest" to report.layeredClassification.hasAndroidManifest,
            "hasValidBinaryManifestHeader" to report.layeredClassification.hasValidBinaryManifestHeader,
            "hasResourcesArsc" to report.layeredClassification.hasResourcesArsc,
            "hasNativeLibs" to report.layeredClassification.hasNativeLibs,
            "hasSignatureBlockFiles" to report.layeredClassification.hasSignatureBlockFiles,
            "hasTrailingData" to report.layeredClassification.hasTrailingData,
            "issues" to report.layeredClassification.issues.map { it.name },
            "summaryNote" to report.layeredClassification.summaryNote
        ),
        "manifest" to report.manifest?.let { m ->
            linkedMapOf(
                "packageName" to m.packageName,
                "versionCode" to m.versionCode,
                "versionName" to m.versionName,
                "minSdkVersion" to m.minSdkVersion,
                "targetSdkVersion" to m.targetSdkVersion,
                "applicationLabel" to m.applicationLabel,
                "sharedUserId" to m.sharedUserId,
                "debuggable" to m.debuggable,
                "testOnly" to m.testOnly,
                "allowBackup" to m.allowBackup,
                "usesCleartextTraffic" to m.usesCleartextTraffic,
                "requestedPermissions" to m.requestedPermissions,
                "intentFilterActions" to m.intentFilterActions,
                "components" to m.components.map { c ->
                    linkedMapOf(
                        "kind" to c.kind.name,
                        "name" to c.name,
                        "exported" to c.exported,
                        "explicitlyExported" to c.explicitlyExported,
                        "hasIntentFilter" to c.hasIntentFilter,
                        "permission" to c.permission
                    )
                }
            )
        },
        "dexFiles" to report.dexFiles.map { d ->
            linkedMapOf(
                "entryName" to d.entryName,
                "version" to d.version,
                "uncompressedSizeBytes" to d.uncompressedSizeBytes,
                "validMagic" to d.validMagic
            )
        },
        "signatureSummary" to linkedMapOf(
            "status" to report.signatureSummary.status.name,
            "verifiedSchemes" to report.signatureSummary.verifiedSchemes,
            "signerSha256Digests" to report.signatureSummary.signerSha256Digests,
            "signerSubjects" to report.signatureSummary.signerSubjects,
            "warnings" to report.signatureSummary.warnings,
            "errors" to report.signatureSummary.errors,
            "caveatNote" to report.signatureSummary.caveatNote
        ),
        "extractedIndicators" to report.extractedIndicators.map { ioc ->
            linkedMapOf(
                "type" to ioc.type.name,
                "value" to ioc.value,
                "normalizedValue" to ioc.normalizedValue,
                "sourceOffset" to ioc.sourceOffset
            )
        },
        "findings" to report.findings.map { f ->
            linkedMapOf(
                "code" to f.code,
                "category" to f.category.name,
                "evidenceClass" to f.evidenceClass.name,
                "title" to f.title,
                "explanation" to f.explanation,
                "severity" to f.severity.name,
                "confidence" to f.confidence.name,
                "ruleId" to f.ruleId,
                "params" to f.params,
                "evidence" to f.evidence.map { e ->
                    linkedMapOf(
                        "class" to e.evidenceClass.name,
                        "label" to e.label,
                        "value" to e.value
                    )
                }
            )
        },
        "limitsHit" to report.limitsHit.map { l ->
            linkedMapOf(
                "kind" to l.kind.name,
                "limit" to l.limit,
                "observed" to l.observed,
                "stage" to l.stage
            )
        }
    )

    fun decode(json: String?): ApkDeepAnalysisReport? {
        if (json.isNullOrBlank()) return null
        val parsed = MiniJsonParser.parseObject(json) ?: return null
        return fromMap(parsed)
    }

    @Suppress("UNCHECKED_CAST")
    fun fromMap(map: Map<String, Any?>): ApkDeepAnalysisReport? {
        val statusName = map["status"] as? String ?: return null
        val status = ApkDeepAnalysisStatus.entries.firstOrNull { it.name == statusName } ?: return null

        val lcMap = map["layeredClassification"] as? Map<String, Any?> ?: return null
        val containerFormat = (lcMap["containerFormat"] as? String)
            ?.let { name -> FileType.entries.firstOrNull { it.name == name } }
            ?: FileType.ZIP
        val packageFormat = (lcMap["packageFormat"] as? String)
            ?.let { name -> PackageFormat.entries.firstOrNull { it.name == name } }
            ?: PackageFormat.UNVERIFIED
        val structureValidation = (lcMap["structureValidation"] as? String)
            ?.let { name -> StructureValidationState.entries.firstOrNull { it.name == name } }
            ?: StructureValidationState.NOT_RUN
        val signatureStatus = (lcMap["signatureStatus"] as? String)
            ?.let { name -> SignatureStatus.entries.firstOrNull { it.name == name } }
            ?: SignatureStatus.NOT_CHECKED
        val issues = (lcMap["issues"] as? List<*>)
            ?.mapNotNull { item -> (item as? String)?.let { n -> ApkStructureIssueCode.entries.firstOrNull { it.name == n } } }
            ?: emptyList()

        val layered = LayeredFileClassification(
            containerFormat = containerFormat,
            declaredExtension = lcMap["declaredExtension"] as? String,
            packageFormat = packageFormat,
            structureValidation = structureValidation,
            signatureStatus = signatureStatus,
            entryCount = (lcMap["entryCount"] as? Number)?.toInt() ?: 0,
            dexEntryCount = (lcMap["dexEntryCount"] as? Number)?.toInt() ?: 0,
            hasAndroidManifest = lcMap["hasAndroidManifest"] as? Boolean ?: false,
            hasValidBinaryManifestHeader = lcMap["hasValidBinaryManifestHeader"] as? Boolean ?: false,
            hasResourcesArsc = lcMap["hasResourcesArsc"] as? Boolean ?: false,
            hasNativeLibs = lcMap["hasNativeLibs"] as? Boolean ?: false,
            hasSignatureBlockFiles = lcMap["hasSignatureBlockFiles"] as? Boolean ?: false,
            hasTrailingData = lcMap["hasTrailingData"] as? Boolean ?: false,
            issues = issues,
            summaryNote = lcMap["summaryNote"] as? String
        )

        val manifestMap = map["manifest"] as? Map<String, Any?>
        val manifest = manifestMap?.let { m ->
            val compList = (m["components"] as? List<*>)?.mapNotNull { raw ->
                val c = raw as? Map<String, Any?> ?: return@mapNotNull null
                val kind = (c["kind"] as? String)
                    ?.let { n -> ApkComponentKind.entries.firstOrNull { it.name == n } }
                    ?: ApkComponentKind.ACTIVITY
                ApkComponentInfo(
                    kind = kind,
                    name = (c["name"] as? String).orEmpty(),
                    exported = c["exported"] as? Boolean ?: false,
                    explicitlyExported = c["explicitlyExported"] as? Boolean,
                    hasIntentFilter = c["hasIntentFilter"] as? Boolean ?: false,
                    permission = c["permission"] as? String
                )
            } ?: emptyList()

            ApkManifestSummary(
                packageName = m["packageName"] as? String,
                versionCode = (m["versionCode"] as? Number)?.toLong(),
                versionName = m["versionName"] as? String,
                minSdkVersion = (m["minSdkVersion"] as? Number)?.toInt(),
                targetSdkVersion = (m["targetSdkVersion"] as? Number)?.toInt(),
                applicationLabel = m["applicationLabel"] as? String,
                sharedUserId = m["sharedUserId"] as? String,
                debuggable = m["debuggable"] as? Boolean ?: false,
                testOnly = m["testOnly"] as? Boolean ?: false,
                allowBackup = m["allowBackup"] as? Boolean,
                usesCleartextTraffic = m["usesCleartextTraffic"] as? Boolean,
                requestedPermissions = (m["requestedPermissions"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                components = compList,
                intentFilterActions = (m["intentFilterActions"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList()
            )
        }

        val dexFiles = (map["dexFiles"] as? List<*>)?.mapNotNull { raw ->
            val d = raw as? Map<String, Any?> ?: return@mapNotNull null
            ApkDexInfo(
                entryName = (d["entryName"] as? String) ?: return@mapNotNull null,
                version = d["version"] as? String,
                uncompressedSizeBytes = (d["uncompressedSizeBytes"] as? Number)?.toLong() ?: 0L,
                validMagic = d["validMagic"] as? Boolean ?: false
            )
        } ?: emptyList()

        val sigMap = map["signatureSummary"] as? Map<String, Any?>
        val signatureSummary = if (sigMap != null) {
            ApkSignatureSummary(
                status = (sigMap["status"] as? String)
                    ?.let { n -> SignatureStatus.entries.firstOrNull { it.name == n } }
                    ?: SignatureStatus.NOT_CHECKED,
                verifiedSchemes = (sigMap["verifiedSchemes"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                signerSha256Digests = (sigMap["signerSha256Digests"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                signerSubjects = (sigMap["signerSubjects"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                warnings = (sigMap["warnings"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                errors = (sigMap["errors"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
                caveatNote = (sigMap["caveatNote"] as? String) ?: ApkSignatureSummary.SIGNATURE_HONESTY_CAVEAT
            )
        } else {
            ApkSignatureSummary(status = signatureStatus)
        }

        val iocs = (map["extractedIndicators"] as? List<*>)?.mapNotNull { raw ->
            val m = raw as? Map<String, Any?> ?: return@mapNotNull null
            val type = (m["type"] as? String)
                ?.let { n -> ExtractedIocType.entries.firstOrNull { it.name == n } }
                ?: return@mapNotNull null
            val value = (m["value"] as? String) ?: return@mapNotNull null
            val norm = (m["normalizedValue"] as? String) ?: value
            ExtractedIoc(
                type = type,
                value = value,
                normalizedValue = norm,
                sourceOffset = (m["sourceOffset"] as? Number)?.toLong() ?: -1L
            )
        } ?: emptyList()

        val findings = (map["findings"] as? List<*>)?.mapNotNull { raw ->
            val f = raw as? Map<String, Any?> ?: return@mapNotNull null
            val code = (f["code"] as? String) ?: return@mapNotNull null
            val cat = (f["category"] as? String)?.let { n -> FindingCategory.entries.firstOrNull { it.name == n } }
                ?: FindingCategory.STRUCTURE
            val evClass = (f["evidenceClass"] as? String)?.let { n -> EvidenceClass.entries.firstOrNull { it.name == n } }
                ?: EvidenceClass.OBSERVATION
            val sev = (f["severity"] as? String)?.let { n -> Severity.entries.firstOrNull { it.name == n } }
                ?: Severity.INFO
            val conf = (f["confidence"] as? String)?.let { n -> Confidence.entries.firstOrNull { it.name == n } }
                ?: Confidence.MEDIUM
            val evList = (f["evidence"] as? List<*>)?.mapNotNull { er ->
                val em = er as? Map<String, Any?> ?: return@mapNotNull null
                Evidence(
                    evidenceClass = (em["class"] as? String)?.let { n -> EvidenceClass.entries.firstOrNull { it.name == n } } ?: evClass,
                    label = (em["label"] as? String).orEmpty(),
                    value = (em["value"] as? String).orEmpty()
                )
            } ?: emptyList()
            val params = (f["params"] as? Map<String, Any?>)
                ?.mapNotNull { (k, v) -> v?.toString()?.let { k to it } }
                ?.toMap()
                ?: emptyMap()
            FindingDraft(
                code = code,
                category = cat,
                evidenceClass = evClass,
                title = (f["title"] as? String).orEmpty(),
                explanation = (f["explanation"] as? String).orEmpty(),
                severity = sev,
                confidence = conf,
                params = params,
                evidence = evList,
                ruleId = f["ruleId"] as? String
            )
        } ?: emptyList()

        val limits = (map["limitsHit"] as? List<*>)?.mapNotNull { raw ->
            val l = raw as? Map<String, Any?> ?: return@mapNotNull null
            val kind = (l["kind"] as? String)?.let { n -> LimitKind.entries.firstOrNull { it.name == n } }
                ?: return@mapNotNull null
            LimitHit(
                kind = kind,
                limit = (l["limit"] as? Number)?.toLong() ?: 0L,
                observed = (l["observed"] as? Number)?.toLong() ?: 0L,
                stage = (l["stage"] as? String).orEmpty()
            )
        } ?: emptyList()

        val timings = (map["stageTimingsMs"] as? Map<String, Any?>)
            ?.mapNotNull { (k, v) -> (v as? Number)?.toLong()?.let { k to it } }
            ?.toMap()
            ?: emptyMap()

        return ApkDeepAnalysisReport(
            status = status,
            layeredClassification = layered,
            manifest = manifest,
            dexFiles = dexFiles,
            nativeAbis = (map["nativeAbis"] as? List<*>)?.mapNotNull { it as? String } ?: emptyList(),
            nativeLibraryCount = (map["nativeLibraryCount"] as? Number)?.toInt() ?: 0,
            signatureSummary = signatureSummary,
            extractedIndicators = iocs,
            findings = findings,
            limitsHit = limits,
            stageTimingsMs = timings,
            errorCode = map["errorCode"] as? String,
            errorMessage = map["errorMessage"] as? String,
            truncatedForIpc = map["truncatedForIpc"] as? Boolean ?: false
        )
    }
}

/**
 * Minimal pure-Kotlin RFC-8259 recursive-descent JSON parser with strict depth cap
 * so isolated-process JSON decoding needs zero Android dependencies.
 */
internal object MiniJsonParser {
    private const val MAX_DEPTH = 32

    fun parseObject(input: String): Map<String, Any?>? {
        val state = State(input)
        state.skipWs()
        if (!state.hasMore() || state.peek() != '{') return null
        return try {
            @Suppress("UNCHECKED_CAST")
            state.readObject(0) as? Map<String, Any?>
        } catch (_: Exception) {
            null
        }
    }

    private class State(private val s: String) {
        var pos = 0

        fun hasMore(): Boolean = pos < s.length
        fun peek(): Char = s[pos]

        fun skipWs() {
            while (pos < s.length && s[pos].isWhitespace()) pos++
        }

        fun readValue(depth: Int): Any? {
            if (depth > MAX_DEPTH) throw IllegalArgumentException("JSON depth exceeded")
            skipWs()
            if (!hasMore()) throw IllegalArgumentException("Unexpected EOF")
            return when (peek()) {
                '{' -> readObject(depth + 1)
                '[' -> readArray(depth + 1)
                '"' -> readString()
                't' -> { expectLiteral("true"); true }
                'f' -> { expectLiteral("false"); false }
                'n' -> { expectLiteral("null"); null }
                else -> readNumber()
            }
        }

        fun readObject(depth: Int): Map<String, Any?> {
            pos++ // '{'
            skipWs()
            val map = LinkedHashMap<String, Any?>()
            if (hasMore() && peek() == '}') {
                pos++
                return map
            }
            while (true) {
                skipWs()
                val key = readString()
                skipWs()
                if (!hasMore() || peek() != ':') throw IllegalArgumentException("Expected ':'")
                pos++
                val value = readValue(depth)
                map[key] = value
                skipWs()
                if (!hasMore()) throw IllegalArgumentException("Unterminated object")
                when (peek()) {
                    ',' -> pos++
                    '}' -> { pos++; return map }
                    else -> throw IllegalArgumentException("Unexpected char in object")
                }
            }
        }

        fun readArray(depth: Int): List<Any?> {
            pos++ // '['
            skipWs()
            val list = ArrayList<Any?>()
            if (hasMore() && peek() == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(readValue(depth))
                skipWs()
                if (!hasMore()) throw IllegalArgumentException("Unterminated array")
                when (peek()) {
                    ',' -> pos++
                    ']' -> { pos++; return list }
                    else -> throw IllegalArgumentException("Unexpected char in array")
                }
            }
        }

        fun readString(): String {
            if (!hasMore() || peek() != '"') throw IllegalArgumentException("Expected '\"'")
            pos++
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= s.length) throw IllegalArgumentException("Unterminated escape")
                        when (val esc = s[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > s.length) throw IllegalArgumentException("Short unicode escape")
                                val hex = s.substring(pos, pos + 4)
                                pos += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        fun expectLiteral(lit: String) {
            if (!s.startsWith(lit, pos)) throw IllegalArgumentException("Expected $lit")
            pos += lit.length
        }

        fun readNumber(): Number {
            val start = pos
            if (hasMore() && peek() == '-') pos++
            while (hasMore() && peek().isDigit()) pos++
            var isFloat = false
            if (hasMore() && peek() == '.') {
                isFloat = true
                pos++
                while (hasMore() && peek().isDigit()) pos++
            }
            if (hasMore() && (peek() == 'e' || peek() == 'E')) {
                isFloat = true
                pos++
                if (hasMore() && (peek() == '+' || peek() == '-')) pos++
                while (hasMore() && peek().isDigit()) pos++
            }
            val token = s.substring(start, pos)
            return if (isFloat) token.toDouble() else token.toLong()
        }
    }
}
