package com.example.sentinel.engine.diagnostics

import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.SentinelEngineInfo
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class DiagnosticExportInput(
    val generatedAtUtcMs: Long,
    val appVersion: String,
    val engineVersion: String = SentinelEngineInfo.ENGINE_VERSION,
    val options: DiagnosticExportOptions,
    val deviceAndroidVersion: String? = null,
    val deviceApiLevel: Int? = null,
    val deviceManufacturerModel: String? = null,
    val capabilities: List<CapabilityStatus>,
    val storageSummary: StorageDiagnosticsSummary,
    val operations: List<OperationDetail>,
    val logs: List<DiagnosticLogEntry>,
    val latestSelfTest: SelfTestReport?,
    val auditVerification: AuditChainVerification,
    val sampleOptionalMetadata: Map<String, ExportSampleMetadata> = emptyMap()
)

data class ExportSampleMetadata(
    val analysisId: String,
    val originalFileName: String?,
    val sha256: String?
)

/**
 * Pure-Kotlin redacted diagnostic report builder supporting structured JSON
 * (`sentinel.diagnostics.export/1`) and human-readable TXT output.
 */
object DiagnosticReportFormatter {
    const val SCHEMA_VERSION = "sentinel.diagnostics.export/1"

    fun build(input: DiagnosticExportInput): DiagnosticExportBundle {
        val opts = input.options
        val includedCategories = buildList {
            add("App & engine versions")
            add("Selected time range (${formatRangeLabel(opts.timeRangeHours)})")
            add("Operation summaries & stage timings (${input.operations.size})")
            add("Diagnostic warnings & errors (${input.logs.size})")
            add("Module capabilities (${input.capabilities.size})")
            add("Local storage & audit-chain verification status")
            if (input.latestSelfTest != null) add("Latest self-test results")
            if (opts.includeDeviceDetails) add("Android version & device model (opted in)")
            if (opts.includeFilenames) add("Original filenames for linked analyses (opted in)")
            if (opts.includeFullHashes) add("Full SHA-256 hashes for linked analyses (opted in)")
        }

        val redactedCategories = buildList {
            add("Raw file contents & byte snippets")
            add("Original file paths & SAF URIs")
            if (!opts.includeFilenames) add("Original filenames")
            if (!opts.includeFullHashes) add("Full file hashes")
            if (!opts.includeDeviceDetails) add("Device manufacturer & model")
            add("Full URLs, query parameters & embedded credentials")
            add("Cookies, authorization headers, API keys & tokens")
            add("Wi-Fi SSID/BSSID, MAC addresses & precise location")
            add("Raw packet payloads & unrelated personal data")
        }

        val content = when (opts.format) {
            DiagnosticExportFormat.JSON -> buildJson(input, includedCategories, redactedCategories)
            DiagnosticExportFormat.TXT -> buildTxt(input, includedCategories, redactedCategories)
        }

        val fileStamp = utcFileStamp(input.generatedAtUtcMs)
        val fileName = "sentinel_diagnostics_${fileStamp}.${opts.format.extension}"

        return DiagnosticExportBundle(
            schemaVersion = SCHEMA_VERSION,
            format = opts.format,
            generatedAtUtcMs = input.generatedAtUtcMs,
            fileName = fileName,
            content = content,
            includedOperationCount = input.operations.size,
            includedLogCount = input.logs.size,
            redactedCategories = redactedCategories,
            includedCategories = includedCategories
        )
    }

    private fun buildJson(
        input: DiagnosticExportInput,
        includedCategories: List<String>,
        redactedCategories: List<String>
    ): String {
        val opts = input.options
        val root = LinkedHashMap<String, Any?>()
        root["schemaVersion"] = SCHEMA_VERSION
        root["generatedAtUtc"] = utcIso(input.generatedAtUtcMs)
        root["generatedAtUtcMs"] = input.generatedAtUtcMs
        root["appVersion"] = input.appVersion
        root["engineVersion"] = input.engineVersion
        root["timeRange"] = formatRangeLabel(opts.timeRangeHours)
        root["redactionPolicy"] = mapOf(
            "includeDeviceDetails" to opts.includeDeviceDetails,
            "includeFilenames" to opts.includeFilenames,
            "includeFullHashes" to opts.includeFullHashes,
            "includedCategories" to includedCategories,
            "redactedCategories" to redactedCategories
        )
        if (opts.includeDeviceDetails) {
            root["device"] = mapOf(
                "androidVersion" to (input.deviceAndroidVersion ?: "Unknown"),
                "apiLevel" to input.deviceApiLevel,
                "model" to (input.deviceManufacturerModel ?: "Unknown")
            )
        }
        root["storage"] = mapOf(
            "databaseOpen" to input.storageSummary.databaseOpen,
            "schemaVersion" to input.storageSummary.schemaVersion,
            "operationRunCount" to input.storageSummary.operationRunCount,
            "operationStepCount" to input.storageSummary.operationStepCount,
            "diagnosticLogCount" to input.storageSummary.diagnosticLogCount,
            "auditLogCount" to input.storageSummary.auditLogCount,
            "quarantineFileCount" to input.storageSummary.quarantineFileCount,
            "quarantineBytes" to input.storageSummary.quarantineBytes,
            "quarantineDirWritable" to input.storageSummary.quarantineDirWritable
        )
        root["auditChain"] = mapOf(
            "status" to input.auditVerification.status.name,
            "checkedCount" to input.auditVerification.checkedCount,
            "firstBrokenRecordId" to input.auditVerification.firstBrokenRecordId,
            "summary" to when (input.auditVerification.status) {
                AuditChainStatus.VALID -> "Local audit-chain verification passed for ${input.auditVerification.checkedCount} records."
                AuditChainStatus.EMPTY -> "No local audit records yet."
                AuditChainStatus.BROKEN -> input.auditVerification.detail
                AuditChainStatus.UNAVAILABLE -> input.auditVerification.detail
            },
            "note" to "Local SHA-256 hash chain verification only; not immutable against privileged SQLite rewrite."
        )
        root["capabilities"] = input.capabilities.map { cap ->
            mapOf(
                "id" to cap.id,
                "title" to cap.title,
                "module" to cap.module.name,
                "state" to cap.state.name,
                "detail" to DiagnosticRedactor.sanitizeMessage(cap.detail)
            )
        }
        root["latestSelfTest"] = input.latestSelfTest?.let { st ->
            mapOf(
                "operationId" to st.operationId,
                "derivedStatus" to st.derivedStatus.name,
                "totalDurationMs" to st.totalDurationMs,
                "passed" to st.passedCount,
                "warn" to st.warnCount,
                "failed" to st.failCount,
                "notTestedOrUnavailable" to st.notTestedCount,
                "checks" to st.checks.map { c ->
                    mapOf(
                        "code" to c.checkCode,
                        "title" to c.title,
                        "module" to c.module.name,
                        "status" to c.status.name,
                        "durationMs" to c.durationMs,
                        "expectedResult" to c.expectedResult?.let { DiagnosticRedactor.sanitizeMessage(it) },
                        "actualResult" to c.actualResult?.let { DiagnosticRedactor.sanitizeMessage(it) },
                        "testDataId" to c.testDataId,
                        "environment" to c.environment,
                        "errorCode" to c.errorCode,
                        "details" to DiagnosticRedactor.sanitizeMessage(c.details),
                        "remediationHint" to c.remediationHint?.let { DiagnosticRedactor.sanitizeMessage(it) }
                    )
                }
            )
        }
        root["selfTestStatusNote"] = if (input.latestSelfTest == null) {
            "Self-test has not been run. No self-test result available."
        } else {
            "Self-test recorded (${input.latestSelfTest.derivedStatus.name})."
        }
        root["operations"] = input.operations.map { detail ->
            val run = detail.run
            val optionalMeta = run.resultRefId?.let { input.sampleOptionalMetadata[it] }
            val opMap = LinkedHashMap<String, Any?>()
            opMap["id"] = run.id
            opMap["traceId"] = run.traceId
            opMap["operationType"] = run.operationType.name
            opMap["sourceModule"] = run.sourceModule.name
            opMap["trigger"] = run.trigger.name
            opMap["status"] = run.status.name
            opMap["startedAtUtc"] = utcIso(run.startedAtUtcMs)
            opMap["finishedAtUtc"] = run.finishedAtUtcMs?.let { utcIso(it) }
            opMap["durationMs"] = run.durationMs
            opMap["summaryCode"] = run.summaryCode
            opMap["summaryText"] = DiagnosticRedactor.sanitizeMessage(run.summaryText)
            opMap["checksRunCount"] = run.checksRunCount
            opMap["checksSkippedCount"] = run.checksSkippedCount
            opMap["executionStagesCount"] = detail.steps.size
            opMap["findingsCount"] = run.findingsCount
            opMap["limitsHitCount"] = run.limitsHitCount
            opMap["loggingCompleteness"] = run.loggingCompleteness.name
            opMap["loggingCompletenessScope"] = "RECORDER_ONLY_NOT_ANALYSIS_COVERAGE"
            opMap["resultRefKind"] = run.resultRefKind
            opMap["resultRefId"] = run.resultRefId
            if (opts.includeFilenames && optionalMeta?.originalFileName != null) {
                opMap["optedInFileName"] = DiagnosticRedactor.sanitizeMessage(optionalMeta.originalFileName, 120)
            }
            if (opts.includeFullHashes && optionalMeta?.sha256 != null) {
                opMap["optedInSha256"] = optionalMeta.sha256
            }
            opMap["steps"] = detail.steps.map { step ->
                mapOf(
                    "seq" to step.sequenceNo,
                    "stageCode" to step.stageCode,
                    "status" to step.status.name,
                    "durationMs" to step.durationMs,
                    "bytesInput" to step.bytesInput,
                    "bytesOutput" to step.bytesOutput,
                    "itemsProcessed" to step.itemsProcessed,
                    "itemsEmitted" to step.itemsEmitted,
                    "skipReasonCode" to step.skipReasonCode,
                    "limitCode" to step.limitCode,
                    "errorCode" to step.errorCode,
                    "errorType" to step.errorType
                )
            }
            opMap
        }
        root["diagnosticLogs"] = input.logs.map { log ->
            mapOf(
                "id" to log.id,
                "atUtc" to utcIso(log.atUtcMs),
                "level" to log.level.name,
                "component" to log.component,
                "code" to log.code,
                "operationId" to log.operationId,
                "message" to DiagnosticRedactor.sanitizeMessage(log.message),
                "exceptionType" to log.exceptionType,
                "stackSummary" to log.stackSummary?.let { DiagnosticRedactor.sanitizeMessage(it) }
            )
        }
        return CanonicalJson.encodeObject(root)
    }

    private fun buildTxt(
        input: DiagnosticExportInput,
        includedCategories: List<String>,
        redactedCategories: List<String>
    ): String = buildString {
        val opts = input.options
        appendLine("SENTINEL DIAGNOSTIC REPORT")
        appendLine("Schema: $SCHEMA_VERSION")
        appendLine("Generated (UTC): ${utcIso(input.generatedAtUtcMs)}")
        appendLine("App Version: ${input.appVersion} | Engine Version: ${input.engineVersion}")
        appendLine("Time Range: ${formatRangeLabel(opts.timeRangeHours)}")
        if (opts.includeDeviceDetails) {
            appendLine("Device (Opt-in): Android ${input.deviceAndroidVersion ?: "Unknown"} (API ${input.deviceApiLevel ?: -1}) · ${input.deviceManufacturerModel ?: "Unknown"}")
        } else {
            appendLine("Device Details: Redacted (not opted in)")
        }
        appendLine()
        appendLine("== PRIVACY & REDACTION ==")
        appendLine("Included: ${includedCategories.joinToString("; ")}")
        appendLine("Redacted: ${redactedCategories.joinToString("; ")}")
        appendLine()
        appendLine("== STORAGE & AUDIT INTEGRITY ==")
        appendLine(
            "Room DB: open=${input.storageSummary.databaseOpen}, schema=v${input.storageSummary.schemaVersion}, " +
                "runs=${input.storageSummary.operationRunCount}, steps=${input.storageSummary.operationStepCount}, " +
                "logs=${input.storageSummary.diagnosticLogCount}, auditRows=${input.storageSummary.auditLogCount}"
        )
        appendLine(
            "Quarantine: files=${input.storageSummary.quarantineFileCount}, bytes=${input.storageSummary.quarantineBytes}, writable=${input.storageSummary.quarantineDirWritable}"
        )
        appendLine(
            when (input.auditVerification.status) {
                AuditChainStatus.VALID ->
                    "Audit Hash Chain: VALID — Local audit-chain verification passed for ${input.auditVerification.checkedCount} records."
                AuditChainStatus.EMPTY ->
                    "Audit Hash Chain: EMPTY (no audit records yet)."
                else ->
                    "Audit Hash Chain: ${input.auditVerification.status.name} (checked=${input.auditVerification.checkedCount}, " +
                        "firstBrokenId=${input.auditVerification.firstBrokenRecordId ?: "none"})."
            }
        )
        appendLine()
        appendLine("== MODULE CAPABILITIES ==")
        for (cap in input.capabilities) {
            appendLine("- [${cap.state.name}] ${cap.title} (${cap.id}): ${DiagnosticRedactor.sanitizeMessage(cap.detail)}")
        }
        appendLine()
        appendLine("== LATEST SELF-TEST ==")
        val st = input.latestSelfTest
        if (st == null) {
            appendLine("Self-test has not been run. No self-test result available.")
        } else {
            appendLine(
                "Overall: ${st.derivedStatus.name} | Duration: ${st.totalDurationMs} ms | " +
                    "PASS=${st.passedCount}, WARN=${st.warnCount}, FAIL=${st.failCount}, NOT_TESTED/UNAVAILABLE=${st.notTestedCount}"
            )
            for (c in st.checks) {
                appendLine("  * [${c.status.name}] ${c.checkCode} (${c.durationMs} ms): ${DiagnosticRedactor.sanitizeMessage(c.details)}")
            }
        }
        appendLine()
        appendLine("== OPERATIONS (${input.operations.size}) ==")
        if (input.operations.isEmpty()) {
            appendLine("No operations in selected range.")
        } else {
            for (detail in input.operations) {
                val run = detail.run
                val optionalMeta = run.resultRefId?.let { input.sampleOptionalMetadata[it] }
                val durLabel = run.durationMs?.let { "${it}ms" } ?: "Unavailable"
                appendLine(
                    "- ${run.operationType.name} [${run.status.name}] id=${run.id} trace=${run.traceId} " +
                        "started=${utcIso(run.startedAtUtcMs)} duration=$durLabel " +
                        "securityChecks=${run.checksRunCount} skipped=${run.checksSkippedCount} " +
                        "executionStages=${detail.steps.size} findings=${run.findingsCount} limitsHit=${run.limitsHitCount} " +
                        "recorderCompleteness=${run.loggingCompleteness.name}"
                )
                appendLine("  Summary: ${DiagnosticRedactor.sanitizeMessage(run.summaryText)}")
                if (opts.includeFilenames && optionalMeta?.originalFileName != null) {
                    appendLine("  Filename (opt-in): ${DiagnosticRedactor.sanitizeMessage(optionalMeta.originalFileName, 120)}")
                }
                if (opts.includeFullHashes && optionalMeta?.sha256 != null) {
                    appendLine("  SHA-256 (opt-in): ${optionalMeta.sha256}")
                }
                for (step in detail.steps) {
                    val extras = buildList {
                        add(step.durationMs?.let { "${it}ms" } ?: "duration=Unavailable")
                        step.bytesInput?.let { add("in=${it}B") }
                        step.itemsEmitted?.let { add("emitted=$it") }
                        step.skipReasonCode?.let { add("skip=$it") }
                        step.limitCode?.let { add("limit=$it") }
                        step.errorCode?.let { add("err=$it") }
                    }.joinToString(", ")
                    appendLine("    ${step.sequenceNo}. ${step.stageCode} -> ${step.status.name}" + if (extras.isNotEmpty()) " ($extras)" else "")
                }
            }
        }
        appendLine()
        appendLine("== DIAGNOSTIC LOGS (${input.logs.size}) ==")
        if (input.logs.isEmpty()) {
            appendLine("No diagnostic errors recorded in selected range.")
        } else {
            for (log in input.logs) {
                appendLine(
                    "- [${log.level.name}] ${utcIso(log.atUtcMs)} ${log.component} ${log.code}" +
                        (log.operationId?.let { " op=$it" } ?: "") +
                        ": ${DiagnosticRedactor.sanitizeMessage(log.message)}"
                )
                log.stackSummary?.let { stack ->
                    appendLine("    stack: ${DiagnosticRedactor.sanitizeMessage(stack)}")
                }
            }
        }
    }

    private fun formatRangeLabel(hours: Int?): String = when (hours) {
        null -> "All available records"
        24 -> "Last 24 hours"
        24 * 7 -> "Last 7 days"
        24 * 30 -> "Last 30 days"
        else -> "Last $hours hours"
    }

    private fun utcIso(ms: Long): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date(ms))
    }

    private fun utcFileStamp(ms: Long): String {
        val fmt = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date(ms))
    }
}
