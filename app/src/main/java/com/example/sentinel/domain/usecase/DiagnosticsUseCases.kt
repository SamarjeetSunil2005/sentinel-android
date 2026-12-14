package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.DiagnosticsRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.engine.common.CanonicalJson
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.AuditChainStatus
import com.example.sentinel.engine.diagnostics.AuditChainVerification
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticExportBundle
import com.example.sentinel.engine.diagnostics.DiagnosticExportInput
import com.example.sentinel.engine.diagnostics.DiagnosticExportOptions
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.DiagnosticReportFormatter
import com.example.sentinel.engine.diagnostics.ExportSampleMetadata
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.RetentionCleanupResult
import com.example.sentinel.engine.diagnostics.SelfTestCheckResult
import com.example.sentinel.engine.diagnostics.SelfTestCheckStatus
import com.example.sentinel.engine.diagnostics.SelfTestReport
import com.example.sentinel.engine.file.ApkStructureValidator
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.MagicByteDetector
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.file.StreamingHasher
import com.example.sentinel.engine.file.StructureValidationState
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

/**
 * Verifiable, deterministic internal diagnostic self-test runner.
 * Never fabricates passing checks for unimplemented or unverified hardware modules.
 */
class RunSelfTestUseCase(
    private val diagnosticsRepository: DiagnosticsRepository,
    private val auditLogRepository: AuditLogRepository,
    private val capabilityInspector: CapabilityInspector,
    private val platformBridge: DiagnosticsPlatformBridge,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider
) {
    suspend operator fun invoke(): Outcome<SelfTestReport> = withContext(dispatchers.io) {
        val startedAt = clock.nowUtcMs()
        val startMono = clock.monotonicNanos()
        val opHandle = diagnosticsRepository.startOperation(
            operationType = OperationType.SELF_TEST,
            sourceModule = SourceModule.SYSTEM,
            trigger = OperationTrigger.SELF_TEST,
            subjectKind = "SELF_TEST",
            summaryCode = "SELF_TEST_STARTED",
            summaryText = "Internal diagnostic self-test started."
        )

        val checks = mutableListOf<SelfTestCheckResult>()
        val envLabel = platformBridge.environmentLabel

        suspend fun runProbe(
            checkCode: String,
            title: String,
            module: SourceModule,
            expectedResult: String,
            testDataId: String,
            block: suspend () -> Triple<SelfTestCheckStatus, String, String?>
        ) {
            val step = diagnosticsRepository.startStep(opHandle, checkCode, title)
            val cStart = clock.nowUtcMs()
            val cMono = clock.monotonicNanos()
            val (status, details, hint) = try {
                block()
            } catch (ce: CancellationException) {
                diagnosticsRepository.cancelStep(step)
                throw ce
            } catch (t: Throwable) {
                if (DiagnosticRedactor.isFatalError(t)) throw t
                Triple(
                    SelfTestCheckStatus.FAIL,
                    "Probe threw ${t::class.simpleName}: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}",
                    "Inspect Diagnostic Logs for details and retry."
                )
            }
            val cEnd = clock.nowUtcMs()
            val durMs = ((clock.monotonicNanos() - cMono).coerceAtLeast(0L)) / 1_000_000L
            val errCode = if (status == SelfTestCheckStatus.FAIL) DiagnosticErrorCatalog.SELF_TEST_CHECK_FAILED else null

            when (status) {
                SelfTestCheckStatus.PASS, SelfTestCheckStatus.WARN -> {
                    diagnosticsRepository.completeStep(
                        step = step,
                        details = mapOf(
                            "status" to status.name,
                            "testDataId" to testDataId,
                            "expected" to expectedResult,
                            "summary" to details
                        ),
                        overrideDurationMs = durMs
                    )
                }
                SelfTestCheckStatus.FAIL -> {
                    diagnosticsRepository.failStep(
                        step = step,
                        errorCode = DiagnosticErrorCatalog.SELF_TEST_CHECK_FAILED,
                        details = mapOf(
                            "testDataId" to testDataId,
                            "expected" to expectedResult,
                            "summary" to details
                        )
                    )
                }
                SelfTestCheckStatus.NOT_TESTED, SelfTestCheckStatus.UNAVAILABLE -> {
                    diagnosticsRepository.completeStep(
                        step = step,
                        details = mapOf(
                            "status" to status.name,
                            "testDataId" to testDataId,
                            "summary" to details
                        ),
                        overrideDurationMs = durMs
                    )
                }
            }

            checks += SelfTestCheckResult(
                checkCode = checkCode,
                title = title,
                module = module,
                status = status,
                startedAtUtcMs = cStart,
                completedAtUtcMs = cEnd,
                durationMs = durMs,
                details = details,
                remediationHint = hint,
                expectedResult = expectedResult,
                actualResult = details,
                testDataId = testDataId,
                environment = envLabel,
                errorCode = errCode
            )
        }

        try {
            // 1. Room database read/write & cleanup probe
            runProbe(
                checkCode = "ROOM_DATABASE_RW",
                title = "Room database read/write probe",
                module = SourceModule.SYSTEM,
                expectedResult = "Temporary row inserts, reads back identically, and deletes cleanly",
                testDataId = "fixture-room-rw-v1"
            ) {
                val ok = diagnosticsRepository.runRoomSelfTestProbe()
                if (ok) {
                    Triple(SelfTestCheckStatus.PASS, "Room write, read-back, and cleanup succeeded.", null)
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        "Room probe record did not round-trip cleanly.",
                        "Verify free storage and restart SENTINEL."
                    )
                }
            }

            // 2. Room schema version check
            runProbe(
                checkCode = "ROOM_SCHEMA_VERSION",
                title = "Database schema version check",
                module = SourceModule.SYSTEM,
                expectedResult = "Room DB open with schemaVersion >= 5",
                testDataId = "fixture-room-schema-v5"
            ) {
                val summary = diagnosticsRepository.getStorageSummary()
                if (summary.databaseOpen && summary.schemaVersion >= 5) {
                    Triple(
                        SelfTestCheckStatus.PASS,
                        "Room database open at schema v${summary.schemaVersion}.",
                        null
                    )
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        "Unexpected Room state: open=${summary.databaseOpen}, version=${summary.schemaVersion}.",
                        "Reopen the app or check database migration logs."
                    )
                }
            }

            // 3. Quarantine directory writable / create-write-read-delete probe
            runProbe(
                checkCode = "QUARANTINE_STORAGE_IO",
                title = "Private quarantine storage I/O",
                module = SourceModule.FILE,
                expectedResult = "Private quarantine dir creates, reads, and removes temporary probe file",
                testDataId = "fixture-quarantine-io-v1"
            ) {
                val (ok, detail) = platformBridge.runQuarantineIoSelfTest()
                if (ok) {
                    Triple(SelfTestCheckStatus.PASS, detail, null)
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        detail,
                        "Ensure internal app storage is writable and not full."
                    )
                }
            }

            // 4. Hardcoded NIST / RFC hash vector verification ("abc")
            runProbe(
                checkCode = "HASH_VECTOR_VERIFICATION",
                title = "Cryptographic digest vectors (SHA-256 / SHA-1 / MD5)",
                module = SourceModule.FILE,
                expectedResult = "SHA-256/SHA-1/MD5 match NIST/RFC vectors for ASCII \"abc\"",
                testDataId = "nist-fips-180-abc"
            ) {
                val abc = "abc".toByteArray(Charsets.US_ASCII)
                val result = StreamingHasher.copyAndHash(
                    input = ByteArrayInputStream(abc),
                    output = null
                )
                val sha256Ok = result.sha256 == EXPECTED_ABC_SHA256
                val sha1Ok = result.sha1 == EXPECTED_ABC_SHA1
                val md5Ok = result.md5 == EXPECTED_ABC_MD5
                if (sha256Ok && sha1Ok && md5Ok) {
                    Triple(
                        SelfTestCheckStatus.PASS,
                        "All three digests matched NIST/RFC test vectors for \"abc\".",
                        null
                    )
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        "Digest mismatch: sha256=$sha256Ok, sha1=$sha1Ok, md5=$md5Ok.",
                        "Device JCA MessageDigest provider returned unexpected output."
                    )
                }
            }

            // 5. Magic-byte identification fixtures (benign synthetic headers)
            runProbe(
                checkCode = "MAGIC_BYTE_DETECTION",
                title = "Magic-byte identification fixtures",
                module = SourceModule.FILE,
                expectedResult = "Synthetic PDF, PNG, and ZIP headers map to PDF, PNG, and ZIP",
                testDataId = "fixture-magic-pdf-png-zip-v1"
            ) {
                val pdfBytes = "%PDF-1.7\n%synthetic\n".toByteArray(Charsets.US_ASCII)
                val pngBytes = byteArrayOf(
                    0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
                    0x00, 0x00, 0x00, 0x0D
                )
                val zipBytes = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00)
                val pdfDet = MagicByteDetector.detect(pdfBytes, pdfBytes.size.toLong()).detectedType
                val pngDet = MagicByteDetector.detect(pngBytes, pngBytes.size.toLong()).detectedType
                val zipDet = MagicByteDetector.detect(zipBytes, zipBytes.size.toLong()).detectedType
                if (pdfDet == FileType.PDF && pngDet == FileType.PNG && zipDet == FileType.ZIP) {
                    Triple(
                        SelfTestCheckStatus.PASS,
                        "Synthetic PDF, PNG, and ZIP headers identified accurately.",
                        null
                    )
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        "Unexpected detections: pdf=$pdfDet, png=$pngDet, zip=$zipDet.",
                        "Inspect MagicByteDetector signatures."
                    )
                }
            }

            // 6. Bounded APK structural validator synthetic fixture probe
            runProbe(
                checkCode = "APK_STRUCTURE_VALIDATOR_FIXTURES",
                title = "Bounded APK structural validator fixtures",
                module = SourceModule.FILE,
                expectedResult = "Valid synthetic APK -> APK_STRUCTURE_VERIFIED (signature NOT_CHECKED); plain ZIP named .apk -> NOT_APK",
                testDataId = "fixture-apk-structure-pair-v1"
            ) {
                val syntheticApk = buildSyntheticZip(
                    "AndroidManifest.xml" to byteArrayOf(0x03, 0x00, 0x08, 0x00, 0x08, 0x00, 0x00, 0x00),
                    "classes.dex" to "dex\n035\u0000".toByteArray(Charsets.US_ASCII)
                )
                val plainZip = buildSyntheticZip(
                    "readme.txt" to "plain archive".toByteArray(Charsets.UTF_8)
                )
                val apkRes = ApkStructureValidator.validate(syntheticApk, declaredExtension = "apk")
                val zipRes = ApkStructureValidator.validate(plainZip, declaredExtension = "apk")
                val ok = apkRes.packageFormat == PackageFormat.APK_STRUCTURE_VERIFIED &&
                    apkRes.structureValidation == StructureValidationState.VERIFIED &&
                    apkRes.signatureStatus == SignatureStatus.NOT_CHECKED &&
                    zipRes.packageFormat == PackageFormat.NOT_APK
                if (ok) {
                    Triple(
                        SelfTestCheckStatus.PASS,
                        "Synthetic APK verified structurally (signature kept NOT_CHECKED) and plain ZIP with .apk extension rejected as NOT_APK.",
                        null
                    )
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        "Unexpected APK validator output: apk=${apkRes.packageFormat}/${apkRes.structureValidation}, zip=${zipRes.packageFormat}.",
                        "Inspect ApkStructureValidator."
                    )
                }
            }

            // 7. Canonical JSON serialization round-trip
            runProbe(
                checkCode = "CANONICAL_JSON_SERIALIZATION",
                title = "Canonical JSON serialization round-trip",
                module = SourceModule.SYSTEM,
                expectedResult = "Encoded canonical JSON map decodes back identically",
                testDataId = "fixture-canonical-json-v1"
            ) {
                val sample = linkedMapOf("HASH_SHA256" to 12L, "SOURCE_OPEN" to 4L, "ROOM_PERSISTENCE" to 9L)
                val encoded = CanonicalJson.encodeCanonicalObject(sample)
                val decoded = CanonicalJson.decodeLongMap(encoded)
                if (decoded == sample) {
                    Triple(SelfTestCheckStatus.PASS, "Canonical JSON encode/decode round-trip matched.", null)
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        "Canonical JSON round-trip mismatch.",
                        "Inspect CanonicalJson parser."
                    )
                }
            }

            // 8. DataStore preferences read/write probe (isolated temporary key)
            runProbe(
                checkCode = "DATASTORE_PREFERENCES_IO",
                title = "DataStore preferences read/write probe",
                module = SourceModule.SYSTEM,
                expectedResult = "Isolated temporary DataStore key writes, reads back, and clears cleanly",
                testDataId = "fixture-datastore-probe-v1"
            ) {
                val (ok, detail) = platformBridge.runDataStoreSelfTest()
                if (ok) {
                    Triple(SelfTestCheckStatus.PASS, detail, null)
                } else {
                    Triple(
                        SelfTestCheckStatus.FAIL,
                        detail,
                        "Check internal app storage permissions."
                    )
                }
            }

            // 9. Clock & monotonic timer sanity
            runProbe(
                checkCode = "CLOCK_AND_MONOTONIC_SANITY",
                title = "Clock & monotonic timer sanity",
                module = SourceModule.SYSTEM,
                expectedResult = "UTC clock >= 2020-01-01 and monotonic nanos non-decreasing",
                testDataId = "fixture-clock-monotonic-v1"
            ) {
                val utcNow = clock.nowUtcMs()
                val m1 = clock.monotonicNanos()
                val m2 = clock.monotonicNanos()
                val utcPlausible = utcNow >= MIN_PLAUSIBLE_UTC_MS
                val monotonicValid = m2 >= m1
                when {
                    utcPlausible && monotonicValid -> Triple(
                        SelfTestCheckStatus.PASS,
                        "UTC clock is plausible and monotonic timer is non-decreasing.",
                        null
                    )
                    !monotonicValid -> Triple(
                        SelfTestCheckStatus.FAIL,
                        "Monotonic clock moved backwards ($m2 < $m1).",
                        "System monotonic timer behaved unexpectedly."
                    )
                    else -> Triple(
                        SelfTestCheckStatus.WARN,
                        "Device UTC wall clock appears unset or before 2020; monotonic timings still function.",
                        "Verify automatic date & time in Android System Settings."
                    )
                }
            }

            // 10. Retention cleanup dry-run
            runProbe(
                checkCode = "RETENTION_DRY_RUN",
                title = "Retention & pruning dry-run",
                module = SourceModule.SYSTEM,
                expectedResult = "Dry-run completes without mutating Room or quarantine data",
                testDataId = "fixture-retention-dryrun-v1"
            ) {
                val dry = diagnosticsRepository.pruneExpiredRecords(dryRun = true)
                Triple(
                    SelfTestCheckStatus.PASS,
                    "Dry-run completed (${dry.operationRunsPruned} eligible op(s), ${dry.diagnosticLogsPruned} log(s), ${dry.expiredQuarantineFilesDeleted} expired temp file(s)).",
                    null
                )
            }

            // 11. Local audit hash chain verification
            runProbe(
                checkCode = "AUDIT_HASH_CHAIN",
                title = "Local audit hash chain integrity",
                module = SourceModule.SYSTEM,
                expectedResult = "SHA-256 link hashes validate sequentially across local audit records",
                testDataId = "fixture-local-audit-chain"
            ) {
                val verification = auditLogRepository.verifyChain()
                when (verification.status) {
                    AuditChainStatus.VALID -> Triple(
                        SelfTestCheckStatus.PASS,
                        "Local audit-chain verification passed for ${verification.checkedCount} records.",
                        null
                    )
                    AuditChainStatus.EMPTY -> Triple(
                        SelfTestCheckStatus.PASS,
                        "Audit log is currently empty (valid initial state).",
                        null
                    )
                    AuditChainStatus.BROKEN -> Triple(
                        SelfTestCheckStatus.FAIL,
                        verification.detail,
                        "Local SQLite audit rows were altered or corrupted outside append order."
                    )
                    AuditChainStatus.UNAVAILABLE -> Triple(
                        SelfTestCheckStatus.WARN,
                        verification.detail,
                        "Retry audit verification."
                    )
                }
            }

            // 12. Honest capability reporting for unimplemented / unverified hardware modules
            val capabilities = capabilityInspector.inspectCurrentCapabilities()
            for (cap in capabilities) {
                if (cap.state != CapabilityState.AVAILABLE) {
                    val honestStatus = when (cap.state) {
                        CapabilityState.CONDITIONAL -> SelfTestCheckStatus.NOT_TESTED
                        CapabilityState.UNAVAILABLE,
                        CapabilityState.UNOBSERVABLE -> SelfTestCheckStatus.UNAVAILABLE
                        CapabilityState.AVAILABLE -> SelfTestCheckStatus.PASS
                    }
                    val stageCode = "CAPABILITY_${cap.id.uppercase()}"
                    diagnosticsRepository.skipStep(
                        handle = opHandle,
                        stageCode = stageCode,
                        stageLabel = cap.title,
                        reasonCode = "CAPABILITY_${cap.state.name}",
                        details = mapOf("capabilityId" to cap.id, "state" to cap.state.name)
                    )
                    val now = clock.nowUtcMs()
                    checks += SelfTestCheckResult(
                        checkCode = stageCode,
                        title = cap.title,
                        module = cap.module,
                        status = honestStatus,
                        startedAtUtcMs = now,
                        completedAtUtcMs = now,
                        durationMs = 0L,
                        details = cap.detail,
                        remediationHint = "Not verified in automated self-tests; requires explicit physical-device validation.",
                        expectedResult = "Capability state reported honestly without fabrication",
                        actualResult = "${cap.state.name}: ${cap.detail}",
                        testDataId = "capability-${cap.id}",
                        environment = envLabel
                    )
                }
            }

            val completedAt = clock.nowUtcMs()
            val totalDurationMs = ((clock.monotonicNanos() - startMono).coerceAtLeast(0L)) / 1_000_000L
            val report = SelfTestReport(
                operationId = opHandle.operationId,
                startedAtUtcMs = startedAt,
                completedAtUtcMs = completedAt,
                totalDurationMs = totalDurationMs,
                checks = checks
            )

            val summaryText = "Self-test ${report.derivedStatus.name}: ${report.passedCount} passed, " +
                "${report.warnCount} warning(s), ${report.failCount} failed, ${report.notTestedCount} not tested/unavailable."
            when (report.derivedStatus) {
                SelfTestCheckStatus.FAIL -> diagnosticsRepository.failOperation(
                    handle = opHandle,
                    errorCode = DiagnosticErrorCatalog.SELF_TEST_CHECK_FAILED,
                    summaryText = summaryText,
                    checksRunCount = report.passedCount + report.warnCount + report.failCount,
                    checksSkippedCount = report.notTestedCount
                )
                SelfTestCheckStatus.WARN -> diagnosticsRepository.markOperationPartial(
                    handle = opHandle,
                    summaryCode = "SELF_TEST_WARN",
                    summaryText = summaryText,
                    checksRunCount = report.passedCount + report.warnCount,
                    checksSkippedCount = report.notTestedCount
                )
                else -> diagnosticsRepository.completeOperation(
                    handle = opHandle,
                    summaryCode = "SELF_TEST_COMPLETE",
                    summaryText = summaryText,
                    checksRunCount = report.passedCount,
                    checksSkippedCount = report.notTestedCount
                )
            }

            runCatching {
                auditLogRepository.append(
                    actor = "USER",
                    action = "SELF_TEST_EXECUTED",
                    targetKind = "OPERATION",
                    targetId = opHandle.operationId,
                    details = mapOf(
                        "derivedStatus" to report.derivedStatus.name,
                        "passed" to report.passedCount,
                        "warn" to report.warnCount,
                        "fail" to report.failCount,
                        "notTested" to report.notTestedCount
                    )
                )
            }

            Outcome.Success(report)
        } catch (ce: CancellationException) {
            diagnosticsRepository.cancelOperation(opHandle, "SELF_TEST_CANCELLED", "Self-test cancelled.")
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            diagnosticsRepository.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.SELF_TEST_CHECK_FAILED,
                summaryText = "Self-test encountered an unexpected error.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Self-test failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}")
            )
        }
    }

    private fun buildSyntheticZip(vararg entries: Pair<String, ByteArray>): ByteArray {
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

    companion object {
        const val EXPECTED_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        const val EXPECTED_ABC_SHA1 = "a9993e364706816aba3e25717850c26c9cd0d89d"
        const val EXPECTED_ABC_MD5 = "900150983cd24fb0d6963f7d28e17f72"
        private const val MIN_PLAUSIBLE_UTC_MS = 1_577_836_800_000L // 2020-01-01T00:00:00Z
    }
}

class BuildDiagnosticExportUseCase(
    private val diagnosticsRepository: DiagnosticsRepository,
    private val auditLogRepository: AuditLogRepository,
    private val capabilityInspector: CapabilityInspector,
    private val settingsRepository: SettingsRepository,
    private val fileAnalysisRepository: FileAnalysisRepository,
    private val platformBridge: DiagnosticsPlatformBridge,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider
) {
    suspend fun buildPreview(
        options: DiagnosticExportOptions,
        latestSelfTest: SelfTestReport?
    ): Outcome<DiagnosticExportBundle> = withContext(dispatchers.io) {
        try {
            val now = clock.nowUtcMs()
            val sinceUtcMs = options.timeRangeHours?.let { now - it.toLong() * 3_600_000L }
            val settings = settingsRepository.settings.first()
            val operations = diagnosticsRepository.getOperationsSince(sinceUtcMs, limit = 100)
            val logs = diagnosticsRepository.getLogsSince(
                sinceUtcMs = sinceUtcMs,
                includeDebug = settings.debugLoggingEnabled,
                limit = 200
            )
            val storageSummary = diagnosticsRepository.getStorageSummary()
            val auditVerification = auditLogRepository.verifyChain()
            val capabilities = capabilityInspector.inspectCurrentCapabilities()

            val optionalMeta: Map<String, ExportSampleMetadata> =
                if (options.includeFilenames || options.includeFullHashes) {
                    val analyses = fileAnalysisRepository.observeRecentAnalyses(limit = 100).first()
                    analyses.associate { rec ->
                        rec.id to ExportSampleMetadata(
                            analysisId = rec.id,
                            originalFileName = if (options.includeFilenames) rec.sample.firstOriginalName else null,
                            sha256 = if (options.includeFullHashes) rec.sample.sha256 else null
                        )
                    }
                } else {
                    emptyMap()
                }

            val bundle = DiagnosticReportFormatter.build(
                DiagnosticExportInput(
                    generatedAtUtcMs = now,
                    appVersion = platformBridge.appVersion,
                    options = options,
                    deviceAndroidVersion = if (options.includeDeviceDetails) platformBridge.androidVersion else null,
                    deviceApiLevel = if (options.includeDeviceDetails) platformBridge.apiLevel else null,
                    deviceManufacturerModel = if (options.includeDeviceDetails) platformBridge.deviceManufacturerModel else null,
                    capabilities = capabilities,
                    storageSummary = storageSummary,
                    operations = operations,
                    logs = logs,
                    latestSelfTest = latestSelfTest,
                    auditVerification = auditVerification,
                    sampleOptionalMetadata = optionalMeta
                )
            )
            Outcome.Success(bundle)
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            Outcome.Failure(
                DomainError.Unexpected("Could not build diagnostic preview: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}")
            )
        }
    }

    suspend fun exportToShareUri(
        options: DiagnosticExportOptions,
        latestSelfTest: SelfTestReport?
    ): Outcome<Pair<DiagnosticExportBundle, String>> = withContext(dispatchers.io) {
        val opHandle = diagnosticsRepository.startOperation(
            operationType = OperationType.REPORT_EXPORT,
            sourceModule = SourceModule.SYSTEM,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "DIAGNOSTIC_EXPORT",
            summaryCode = "EXPORT_STARTED",
            summaryText = "Generating redacted ${options.format.name} diagnostic report."
        )
        try {
            val buildStep = diagnosticsRepository.startStep(opHandle, "BUILD_REPORT", "Build redacted diagnostic report")
            val previewOutcome = buildPreview(options, latestSelfTest)
            if (previewOutcome is Outcome.Failure) {
                diagnosticsRepository.failStep(buildStep, DiagnosticErrorCatalog.LOG_EXPORT_FAILED)
                diagnosticsRepository.failOperation(
                    handle = opHandle,
                    errorCode = DiagnosticErrorCatalog.LOG_EXPORT_FAILED,
                    summaryText = previewOutcome.error.userMessage
                )
                return@withContext previewOutcome
            }
            val bundle = (previewOutcome as Outcome.Success).value
            diagnosticsRepository.completeStep(
                step = buildStep,
                bytesOutput = bundle.content.toByteArray(Charsets.UTF_8).size.toLong(),
                itemsProcessed = bundle.includedOperationCount + bundle.includedLogCount
            )

            val writeStep = diagnosticsRepository.startStep(opHandle, "WRITE_SHARE_FILE", "Write temporary share file")
            val uriString = platformBridge.writeExportFileForShare(bundle.fileName, bundle.content)
            if (uriString == null) {
                diagnosticsRepository.failStep(writeStep, DiagnosticErrorCatalog.LOG_EXPORT_FAILED)
                diagnosticsRepository.failOperation(
                    handle = opHandle,
                    errorCode = DiagnosticErrorCatalog.LOG_EXPORT_FAILED,
                    summaryText = "Could not write temporary export file."
                )
                return@withContext Outcome.Failure(
                    DomainError.StorageUnavailable("Could not write temporary diagnostic export file.")
                )
            }
            diagnosticsRepository.completeStep(
                writeStep,
                bytesOutput = bundle.content.toByteArray(Charsets.UTF_8).size.toLong()
            )

            diagnosticsRepository.completeOperation(
                handle = opHandle,
                summaryCode = "EXPORT_COMPLETE",
                summaryText = "Prepared redacted ${options.format.name} report (${bundle.includedOperationCount} op(s), ${bundle.includedLogCount} log(s)).",
                checksRunCount = 2
            )

            runCatching {
                auditLogRepository.append(
                    actor = "USER",
                    action = "DIAGNOSTIC_EXPORT",
                    targetKind = "DIAGNOSTIC_REPORT",
                    targetId = options.format.name,
                    details = mapOf(
                        "format" to options.format.name,
                        "includeDeviceDetails" to options.includeDeviceDetails,
                        "includeFilenames" to options.includeFilenames,
                        "includeFullHashes" to options.includeFullHashes,
                        "operationCount" to bundle.includedOperationCount,
                        "logCount" to bundle.includedLogCount
                    )
                )
            }

            Outcome.Success(bundle to uriString)
        } catch (ce: CancellationException) {
            diagnosticsRepository.cancelOperation(opHandle, "EXPORT_CANCELLED", "Diagnostic export cancelled.")
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            diagnosticsRepository.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.LOG_EXPORT_FAILED,
                summaryText = "Diagnostic export failed.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Diagnostic export failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}")
            )
        }
    }
}

class RunRetentionCleanupUseCase(
    private val diagnosticsRepository: DiagnosticsRepository,
    private val auditLogRepository: AuditLogRepository,
    private val dispatchers: DispatcherProvider
) {
    suspend operator fun invoke(dryRun: Boolean = false): Outcome<RetentionCleanupResult> = withContext(dispatchers.io) {
        val opHandle = diagnosticsRepository.startOperation(
            operationType = OperationType.RETENTION_CLEANUP,
            sourceModule = SourceModule.SYSTEM,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "RETENTION",
            summaryCode = "RETENTION_STARTED",
            summaryText = if (dryRun) "Retention dry-run started." else "Retention cleanup started."
        )
        try {
            val step = diagnosticsRepository.startStep(opHandle, "PRUNE_EXPIRED_RECORDS", "Prune expired logs and temporary copies")
            val result = diagnosticsRepository.pruneExpiredRecords(dryRun = dryRun)
            diagnosticsRepository.completeStep(
                step = step,
                itemsProcessed = result.operationRunsPruned + result.diagnosticLogsPruned + result.expiredQuarantineFilesDeleted,
                details = mapOf(
                    "dryRun" to dryRun,
                    "opsPruned" to result.operationRunsPruned,
                    "logsPruned" to result.diagnosticLogsPruned,
                    "auditPruned" to result.auditLogsPruned,
                    "tempFilesDeleted" to result.expiredQuarantineFilesDeleted,
                    "failedDeletions" to result.failedDeletions
                )
            )
            diagnosticsRepository.completeOperation(
                handle = opHandle,
                summaryCode = "RETENTION_COMPLETE",
                summaryText = "Pruned ${result.operationRunsPruned} op(s), ${result.diagnosticLogsPruned} log(s), ${result.expiredQuarantineFilesDeleted} expired file(s).",
                checksRunCount = 1
            )
            if (!dryRun) {
                runCatching {
                    auditLogRepository.append(
                        actor = "USER",
                        action = "RETENTION_CLEANUP_EXECUTED",
                        targetKind = "LOCAL_STORAGE",
                        details = mapOf(
                            "opsPruned" to result.operationRunsPruned,
                            "logsPruned" to result.diagnosticLogsPruned,
                            "auditPruned" to result.auditLogsPruned,
                            "tempFilesDeleted" to result.expiredQuarantineFilesDeleted
                        )
                    )
                }
            }
            Outcome.Success(result)
        } catch (ce: CancellationException) {
            diagnosticsRepository.cancelOperation(opHandle, "RETENTION_CANCELLED", "Retention cleanup cancelled.")
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            diagnosticsRepository.failOperation(
                handle = opHandle,
                errorCode = DiagnosticErrorCatalog.RETENTION_CLEANUP_FAILED,
                summaryText = "Retention cleanup failed.",
                throwable = t
            )
            Outcome.Failure(
                DomainError.Unexpected("Retention cleanup failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}")
            )
        }
    }
}

class VerifyAuditChainUseCase(
    private val auditLogRepository: AuditLogRepository,
    private val diagnosticsRepository: DiagnosticsRepository,
    private val dispatchers: DispatcherProvider
) {
    suspend operator fun invoke(): AuditChainVerification = withContext(dispatchers.io) {
        val result = auditLogRepository.verifyChain()
        if (result.status == AuditChainStatus.BROKEN) {
            diagnosticsRepository.log(
                level = DiagnosticLogLevel.ERROR,
                component = "diagnostics.audit",
                code = "AUDIT_CHAIN_BROKEN",
                message = result.detail,
                details = mapOf(
                    "firstBrokenRecordId" to result.firstBrokenRecordId,
                    "checkedCount" to result.checkedCount
                )
            )
        }
        result
    }
}
