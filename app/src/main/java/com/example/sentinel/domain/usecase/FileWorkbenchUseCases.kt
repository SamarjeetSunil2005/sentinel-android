package com.example.sentinel.domain.usecase

import com.example.sentinel.core.common.DispatcherProvider
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.platform.SampleQuarantineStore
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.diagnostics.StepStatus
import com.example.sentinel.engine.file.EntropyAnalysisResult
import com.example.sentinel.engine.file.HexFormatter
import com.example.sentinel.engine.file.HexPage
import com.example.sentinel.engine.file.IocExtractionResult
import com.example.sentinel.engine.file.IocExtractor
import com.example.sentinel.engine.file.StringsExtractionResult
import com.example.sentinel.engine.file.StringsExtractor
import com.example.sentinel.engine.model.SourceModule
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.withContext

data class FileWorkbenchSnapshot(
    val analysisId: String,
    val stringsResult: StringsExtractionResult,
    val entropyResult: EntropyAnalysisResult,
    val iocResult: IocExtractionResult,
    val hexPage: HexPage
)

class InspectFileWorkbenchUseCase(
    private val sampleStore: SampleQuarantineStore,
    private val fileRepository: FileAnalysisRepository,
    private val clock: SentinelClock,
    private val dispatchers: DispatcherProvider,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) {
    suspend operator fun invoke(
        record: FileAnalysisRecord,
        minStringLength: Int = StringsExtractor.DEFAULT_MIN_LENGTH
    ): Outcome<FileWorkbenchSnapshot> = withContext(dispatchers.io) {
        val opHandle = operationRecorder.startOperation(
            operationType = OperationType.FILE_WORKBENCH,
            sourceModule = SourceModule.FILE,
            trigger = OperationTrigger.USER_ACTION,
            subjectKind = "FILE_ANALYSIS",
            subjectId = record.id,
            summaryCode = "FILE_WORKBENCH_STARTED",
            summaryText = "File static workbench started."
        )
        try {
            val storedPath = record.sample.storedPath
            if (storedPath == null || !sampleStore.quarantineFileExists(storedPath)) {
                val checkStep = operationRecorder.startStep(opHandle, "QUARANTINE_LOOKUP", "Verify quarantined copy")
                operationRecorder.failStep(checkStep, DiagnosticErrorCatalog.FS_SOURCE_UNAVAILABLE)
                operationRecorder.failOperation(
                    handle = opHandle,
                    errorCode = DiagnosticErrorCatalog.FS_SOURCE_UNAVAILABLE,
                    summaryText = "Quarantined copy is no longer stored on device."
                )
                return@withContext Outcome.Failure(
                    DomainError.NotFound("The quarantined file copy is no longer stored on device.")
                )
            }

            val stringsStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "STRINGS_EXTRACTION",
                stageLabel = "Bounded string extraction",
                bytesInput = record.sample.sizeBytes
            )
            val stringsOutcome = sampleStore.extractStrings(
                relativePath = storedPath,
                minLength = minStringLength
            )
            if (stringsOutcome is Outcome.Failure) {
                operationRecorder.failStep(stringsStep, DiagnosticErrorCatalog.FS_ANALYSIS_FAILED)
                operationRecorder.failOperation(opHandle, DiagnosticErrorCatalog.FS_ANALYSIS_FAILED, "String extraction failed.")
                return@withContext stringsOutcome
            }
            val stringsResult = (stringsOutcome as Outcome.Success).value
            val stringsLimitCode = stringsResult.limitCode
            operationRecorder.completeStep(
                step = stringsStep,
                bytesInput = stringsResult.bytesScanned,
                itemsEmitted = stringsResult.strings.size,
                details = buildMap {
                    put("truncated", stringsResult.truncated)
                    put("itemsLimit", stringsResult.maxStringsLimit)
                    put("bytesScanned", stringsResult.bytesScanned)
                    put("highConfidenceCount", stringsResult.highConfidenceCount)
                    put("lowConfidenceCount", stringsResult.lowConfidenceCount)
                    put("ruleVersion", stringsResult.ruleVersion)
                },
                status = if (stringsResult.truncated) StepStatus.PARTIAL else StepStatus.SUCCESS,
                limitCode = stringsLimitCode
            )

            val entropyStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "ENTROPY_ANALYSIS",
                stageLabel = "Block entropy analysis",
                bytesInput = record.sample.sizeBytes
            )
            val entropyOutcome = sampleStore.analyzeEntropy(
                relativePath = storedPath,
                detectedType = record.sample.detectedType
            )
            if (entropyOutcome is Outcome.Failure) {
                operationRecorder.failStep(entropyStep, DiagnosticErrorCatalog.FS_ANALYSIS_FAILED)
                operationRecorder.failOperation(opHandle, DiagnosticErrorCatalog.FS_ANALYSIS_FAILED, "Entropy analysis failed.")
                return@withContext entropyOutcome
            }
            val entropyResult = (entropyOutcome as Outcome.Success).value
            val entropyLimitCode = if (entropyResult.truncated) "MAX_BYTES_SCANNED" else null
            operationRecorder.completeStep(
                step = entropyStep,
                bytesInput = entropyResult.bytesScanned,
                itemsEmitted = entropyResult.blocks.size,
                details = mapOf(
                    "truncated" to entropyResult.truncated,
                    "windowSizeBytes" to entropyResult.windowSizeBytes,
                    "windowsEvaluated" to entropyResult.blocks.size
                ),
                status = if (entropyResult.truncated) StepStatus.PARTIAL else StepStatus.SUCCESS,
                limitCode = entropyLimitCode
            )

            val hexStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "HEX_PAGE_READ",
                stageLabel = "Read initial hex page"
            )
            val hexOutcome = sampleStore.readHexPage(
                relativePath = storedPath,
                offset = 0L,
                pageSize = HexFormatter.DEFAULT_PAGE_SIZE
            )
            if (hexOutcome is Outcome.Failure) {
                operationRecorder.failStep(hexStep, DiagnosticErrorCatalog.FS_ANALYSIS_FAILED)
                operationRecorder.failOperation(opHandle, DiagnosticErrorCatalog.FS_ANALYSIS_FAILED, "Hex preview read failed.")
                return@withContext hexOutcome
            }
            val hexPage = (hexOutcome as Outcome.Success).value
            operationRecorder.completeStep(hexStep, bytesOutput = hexPage.bytesRead.toLong())

            val iocStep = operationRecorder.startStep(
                handle = opHandle,
                stageCode = "IOC_EXTRACTION",
                stageLabel = "Extract network and hash IOCs"
            )
            val iocResult = IocExtractor.extract(stringsResult.strings)
            if (iocResult.iocs.isNotEmpty()) {
                fileRepository.recordExtractedIndicators(
                    analysisId = record.id,
                    iocs = iocResult.iocs,
                    observedAtUtcMs = clock.nowUtcMs()
                )
            }
            operationRecorder.completeStep(iocStep, itemsEmitted = iocResult.iocs.size)

            val limitsHitCount = listOfNotNull(stringsLimitCode, entropyLimitCode).size
            val summaryText = buildString {
                append("Static workbench extracted ${stringsResult.strings.size} string(s) ")
                append("(${stringsResult.highConfidenceCount} readable, ${stringsResult.lowConfidenceCount} raw/noisy) ")
                append("and ${iocResult.iocs.size} IOC(s)")
                if (limitsHitCount > 0) append(" ($limitsHitCount extraction limit(s) reached)")
                append(".")
            }
            if (limitsHitCount > 0) {
                operationRecorder.markOperationPartial(
                    handle = opHandle,
                    summaryCode = "FILE_WORKBENCH_PARTIAL",
                    summaryText = summaryText,
                    checksRunCount = 4,
                    limitsHitCount = limitsHitCount,
                    resultRefKind = "FILE_ANALYSIS",
                    resultRefId = record.id
                )
            } else {
                operationRecorder.completeOperation(
                    handle = opHandle,
                    summaryCode = "FILE_WORKBENCH_COMPLETE",
                    summaryText = summaryText,
                    checksRunCount = 4,
                    limitsHitCount = 0,
                    resultRefKind = "FILE_ANALYSIS",
                    resultRefId = record.id
                )
            }

            Outcome.Success(
                FileWorkbenchSnapshot(
                    analysisId = record.id,
                    stringsResult = stringsResult,
                    entropyResult = entropyResult,
                    iocResult = iocResult,
                    hexPage = hexPage
                )
            )
        } catch (ce: CancellationException) {
            operationRecorder.cancelOperation(opHandle, DiagnosticErrorCatalog.FS_OPERATION_CANCELLED, "Workbench cancelled.")
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            operationRecorder.failOperation(opHandle, DiagnosticErrorCatalog.FS_ANALYSIS_FAILED, "Static workbench failed.", throwable = t)
            Outcome.Failure(DomainError.Unexpected("Static workbench failed: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}"))
        }
    }
}

class ReadFileHexPageUseCase(
    private val sampleStore: SampleQuarantineStore,
    private val dispatchers: DispatcherProvider
) {
    suspend operator fun invoke(
        storedPath: String,
        offset: Long,
        pageSize: Int = HexFormatter.DEFAULT_PAGE_SIZE
    ): Outcome<HexPage> = withContext(dispatchers.io) {
        sampleStore.readHexPage(
            relativePath = storedPath,
            offset = offset,
            pageSize = pageSize
        )
    }
}
