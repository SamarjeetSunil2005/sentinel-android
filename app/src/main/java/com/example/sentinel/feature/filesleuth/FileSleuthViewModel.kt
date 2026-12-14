package com.example.sentinel.feature.filesleuth

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelCopy
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileDeletionResult
import com.example.sentinel.domain.entity.FileDeletionScope
import com.example.sentinel.domain.entity.ImportProgress
import com.example.sentinel.domain.repository.BatchScanRepository
import com.example.sentinel.domain.repository.FileAnalysisRepository
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.BatchExecutionController
import com.example.sentinel.domain.usecase.DeleteFileSampleUseCase
import com.example.sentinel.domain.usecase.ImportAndAnalyzeFileUseCase
import com.example.sentinel.domain.usecase.InspectFileWorkbenchUseCase
import com.example.sentinel.domain.usecase.PrepareBatchPlanUseCase
import com.example.sentinel.domain.usecase.ReadFileHexPageUseCase
import com.example.sentinel.domain.usecase.RunBatchFileScanUseCase
import com.example.sentinel.domain.usecase.RunDeepApkAnalysisUseCase
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.file.BatchPlan
import com.example.sentinel.engine.file.BatchScanRecord
import com.example.sentinel.engine.file.StringsExtractor
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class FileSleuthUiState(
    val analyses: List<FileAnalysisRecord> = emptyList(),
    val importCapMiB: Int = ResourceBudget.DEFAULT_IMPORT_CAP_MIB,
    val activeImport: ImportProgress? = null,
    val pendingBatchPlan: BatchPlan? = null,
    val activeBatchId: String? = null,
    val activeBatchItemProgress: Pair<String, ImportProgress>? = null,
    val isBatchExecuting: Boolean = false,
    val recentBatches: List<BatchScanRecord> = emptyList(),
    val errorMessage: String? = null,
    val statusBanner: String? = null,
    val lastCompletedAnalysisId: String? = null
) {
    val activeBatch: BatchScanRecord?
        get() = activeBatchId?.let { id -> recentBatches.firstOrNull { it.id == id } }
}

class FileSleuthViewModel(
    private val fileRepository: FileAnalysisRepository,
    settingsRepository: SettingsRepository,
    private val importAndAnalyzeFile: ImportAndAnalyzeFileUseCase,
    private val deleteFileSample: DeleteFileSampleUseCase,
    private val inspectFileWorkbench: InspectFileWorkbenchUseCase? = null,
    private val readFileHexPage: ReadFileHexPageUseCase? = null,
    private val runDeepApkAnalysis: RunDeepApkAnalysisUseCase? = null,
    private val batchScanRepository: BatchScanRepository? = null,
    private val prepareBatchPlan: PrepareBatchPlanUseCase? = null,
    private val runBatchFileScan: RunBatchFileScanUseCase? = null
) : ViewModel() {

    private val transientState = MutableStateFlow(TransientState())
    private val workbenchByAnalysis = MutableStateFlow<Map<String, FileWorkbenchUiState>>(emptyMap())
    private val deepApkRunning = MutableStateFlow<Set<String>>(emptySet())
    private val deepApkErrors = MutableStateFlow<Map<String, String>>(emptyMap())
    private var activeImportJob: Job? = null
    private var activeBatchJob: Job? = null
    private var activeBatchController: BatchExecutionController? = null

    private val recentBatchesFlow = batchScanRepository?.observeRecentBatches(limit = 10)
        ?: flowOf(emptyList())

    val uiState: StateFlow<FileSleuthUiState> = combine(
        fileRepository.observeRecentAnalyses(limit = 50),
        settingsRepository.settings,
        recentBatchesFlow,
        transientState
    ) { analyses, settings, batches, transient ->
        FileSleuthUiState(
            analyses = analyses,
            importCapMiB = settings.importCapMiB,
            activeImport = transient.activeImport,
            pendingBatchPlan = transient.pendingBatchPlan,
            activeBatchId = transient.activeBatchId,
            activeBatchItemProgress = transient.activeBatchItemProgress,
            isBatchExecuting = transient.isBatchExecuting,
            recentBatches = batches,
            errorMessage = transient.errorMessage,
            statusBanner = transient.statusBanner,
            lastCompletedAnalysisId = transient.lastCompletedAnalysisId
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = FileSleuthUiState()
    )

    fun observeAnalysisById(analysisId: String): StateFlow<FileAnalysisRecord?> =
        fileRepository.observeAnalysisById(analysisId)
            .stateIn(
                scope = viewModelScope,
                started = SharingStarted.WhileSubscribed(5_000),
                initialValue = null
            )

    val workbenchStates: StateFlow<Map<String, FileWorkbenchUiState>> = workbenchByAnalysis
    val deepApkRunningIds: StateFlow<Set<String>> = deepApkRunning
    val deepApkErrorById: StateFlow<Map<String, String>> = deepApkErrors

    fun runDeepApkInspection(record: FileAnalysisRecord) {
        val useCase = runDeepApkAnalysis ?: return
        if (record.id in deepApkRunning.value) return
        deepApkRunning.update { it + record.id }
        deepApkErrors.update { it - record.id }
        viewModelScope.launch {
            try {
                when (val result = useCase(record)) {
                    is Outcome.Success -> {
                        deepApkErrors.update { it - record.id }
                    }
                    is Outcome.Failure -> {
                        deepApkErrors.update { it + (record.id to result.error.userMessage) }
                    }
                }
            } finally {
                deepApkRunning.update { it - record.id }
            }
        }
    }

    fun loadWorkbench(
        record: FileAnalysisRecord,
        minStringLength: Int = StringsExtractor.DEFAULT_MIN_LENGTH
    ) {
        val useCase = inspectFileWorkbench ?: return
        workbenchByAnalysis.update { map ->
            map + (record.id to (map[record.id] ?: FileWorkbenchUiState()).copy(isLoading = true, errorMessage = null))
        }
        viewModelScope.launch {
            when (val res = useCase(record, minStringLength)) {
                is Outcome.Success -> {
                    workbenchByAnalysis.update { map ->
                        map + (record.id to FileWorkbenchUiState(isLoading = false, snapshot = res.value))
                    }
                }
                is Outcome.Failure -> {
                    workbenchByAnalysis.update { map ->
                        map + (record.id to FileWorkbenchUiState(isLoading = false, errorMessage = res.error.userMessage))
                    }
                }
            }
        }
    }

    fun loadHexPage(analysisId: String, storedPath: String, offset: Long) {
        val useCase = readFileHexPage ?: return
        val existing = workbenchByAnalysis.value[analysisId] ?: return
        val currentSnapshot = existing.snapshot ?: return
        workbenchByAnalysis.update { map ->
            map + (analysisId to existing.copy(isLoadingHexPage = true))
        }
        viewModelScope.launch {
            when (val res = useCase(storedPath = storedPath, offset = offset)) {
                is Outcome.Success -> {
                    workbenchByAnalysis.update { map ->
                        map + (analysisId to existing.copy(
                            isLoadingHexPage = false,
                            snapshot = currentSnapshot.copy(hexPage = res.value)
                        ))
                    }
                }
                is Outcome.Failure -> {
                    workbenchByAnalysis.update { map ->
                        map + (analysisId to existing.copy(
                            isLoadingHexPage = false,
                            errorMessage = res.error.userMessage
                        ))
                    }
                }
            }
        }
    }

    fun importFile(uriString: String) {
        activeImportJob?.cancel()
        transientState.update {
            it.copy(
                activeImport = ImportProgress("Preparing your file…", 0L, null),
                errorMessage = null,
                statusBanner = null,
                lastCompletedAnalysisId = null
            )
        }
        activeImportJob = viewModelScope.launch {
            try {
                val result = importAndAnalyzeFile(uriString) { progress ->
                    transientState.update { it.copy(activeImport = progress) }
                }
                when (result) {
                    is Outcome.Success -> {
                        val fileName = result.value.sample.firstOriginalName ?: "file"
                        val verdictText = SentinelCopy.verdictLabel(result.value.verdict)
                        transientState.update {
                            it.copy(
                                activeImport = null,
                                errorMessage = null,
                                statusBanner = "Checked $fileName · $verdictText",
                                lastCompletedAnalysisId = result.value.id
                            )
                        }
                    }
                    is Outcome.Failure -> {
                        transientState.update {
                            it.copy(
                                activeImport = null,
                                errorMessage = result.error.userMessage,
                                statusBanner = null
                            )
                        }
                    }
                }
            } catch (_: CancellationException) {
                transientState.update {
                    it.copy(
                        activeImport = null,
                        errorMessage = null,
                        statusBanner = "File check cancelled."
                    )
                }
            }
        }
    }

    fun cancelActiveImport() {
        activeImportJob?.cancel()
        activeImportJob = null
    }

    fun deleteSample(sampleId: String, onDeleted: () -> Unit = {}) {
        deleteSampleWithScope(
            sampleId = sampleId,
            scope = FileDeletionScope.FILE_AND_HISTORY,
            onCompleted = { onDeleted() }
        )
    }

    fun deleteSampleWithScope(
        sampleId: String,
        scope: FileDeletionScope,
        onCompleted: (FileDeletionResult) -> Unit = {}
    ) {
        viewModelScope.launch {
            when (val res = deleteFileSample.delete(sampleId, scope)) {
                is Outcome.Success -> {
                    if (res.value.temporaryFileRemoved) {
                        val affectedIds = uiState.value.analyses
                            .filter { it.sample.id == sampleId }
                            .map { it.id }
                            .toSet()
                        if (affectedIds.isNotEmpty()) {
                            workbenchByAnalysis.update { map -> map - affectedIds }
                        }
                    }
                    transientState.update {
                        it.copy(
                            errorMessage = null,
                            statusBanner = res.value.userMessage
                        )
                    }
                    onCompleted(res.value)
                }
                is Outcome.Failure -> {
                    transientState.update {
                        it.copy(errorMessage = res.error.userMessage)
                    }
                }
            }
        }
    }

    fun prepareBatchSelection(uriStrings: List<String>) {
        if (uriStrings.isEmpty()) return
        val prepare = prepareBatchPlan ?: return
        viewModelScope.launch {
            val plan = prepare(uriStrings)
            transientState.update {
                it.copy(
                    pendingBatchPlan = plan,
                    errorMessage = null
                )
            }
        }
    }

    fun dismissBatchReview() {
        transientState.update { it.copy(pendingBatchPlan = null) }
    }

    fun startConfirmedBatch() {
        val plan = transientState.value.pendingBatchPlan ?: return
        val runner = runBatchFileScan ?: return
        if (transientState.value.isBatchExecuting) return
        val candidates = plan.includedCandidates
        if (candidates.isEmpty()) {
            transientState.update {
                it.copy(
                    pendingBatchPlan = null,
                    errorMessage = "No eligible files were within the batch limits."
                )
            }
            return
        }

        val controller = BatchExecutionController()
        activeBatchController = controller
        transientState.update {
            it.copy(
                pendingBatchPlan = null,
                isBatchExecuting = true,
                activeBatchItemProgress = null,
                errorMessage = null,
                statusBanner = null
            )
        }

        activeBatchJob = viewModelScope.launch {
            try {
                when (val result = runner.runNewBatch(
                    candidates = candidates,
                    controller = controller,
                    onBatchCreated = { createdId ->
                        transientState.update { it.copy(activeBatchId = createdId) }
                    },
                    onItemProgress = { itemId, progress ->
                        transientState.update { state ->
                            val latestRunningId = uiState.value.recentBatches.firstOrNull()?.id
                            state.copy(
                                activeBatchId = state.activeBatchId ?: latestRunningId,
                                activeBatchItemProgress = itemId to progress
                            )
                        }
                    }
                )) {
                    is Outcome.Success -> {
                        val b = result.value
                        transientState.update {
                            it.copy(
                                activeBatchId = b.id,
                                isBatchExecuting = false,
                                activeBatchItemProgress = null,
                                statusBanner = "Batch ${b.status.displayLabel.lowercase()} · ${b.completedCount}/${b.totalCount} completed."
                            )
                        }
                    }
                    is Outcome.Failure -> {
                        transientState.update {
                            it.copy(
                                isBatchExecuting = false,
                                activeBatchItemProgress = null,
                                errorMessage = result.error.userMessage
                            )
                        }
                    }
                }
            } catch (_: CancellationException) {
                transientState.update {
                    it.copy(
                        isBatchExecuting = false,
                        activeBatchItemProgress = null
                    )
                }
            } finally {
                activeBatchController = null
            }
        }
    }

    fun cancelCurrentBatchItem() {
        activeBatchController?.cancelCurrentItem()
    }

    fun skipBatchItem(itemId: String) {
        activeBatchController?.skipQueuedItem(itemId)
    }

    fun cancelRemainingBatchItems() {
        activeBatchController?.cancelRemaining()
    }

    fun retryBatchFailedItems(batchId: String) {
        val runner = runBatchFileScan ?: return
        if (transientState.value.isBatchExecuting) return
        val controller = BatchExecutionController()
        activeBatchController = controller
        transientState.update {
            it.copy(
                activeBatchId = batchId,
                isBatchExecuting = true,
                activeBatchItemProgress = null,
                errorMessage = null,
                statusBanner = null
            )
        }
        activeBatchJob = viewModelScope.launch {
            try {
                when (val result = runner.retryFailedItems(
                    batchId = batchId,
                    controller = controller,
                    onItemProgress = { itemId, progress ->
                        transientState.update { state ->
                            state.copy(activeBatchItemProgress = itemId to progress)
                        }
                    }
                )) {
                    is Outcome.Success -> {
                        val b = result.value
                        transientState.update {
                            it.copy(
                                activeBatchId = b.id,
                                isBatchExecuting = false,
                                activeBatchItemProgress = null,
                                statusBanner = "Batch retry ${b.status.displayLabel.lowercase()} · ${b.completedCount}/${b.totalCount} completed."
                            )
                        }
                    }
                    is Outcome.Failure -> {
                        transientState.update {
                            it.copy(
                                isBatchExecuting = false,
                                activeBatchItemProgress = null,
                                errorMessage = result.error.userMessage
                            )
                        }
                    }
                }
            } finally {
                activeBatchController = null
            }
        }
    }

    fun openBatchSummary(batchId: String) {
        transientState.update { it.copy(activeBatchId = batchId) }
    }

    fun dismissBatchSummary() {
        if (!transientState.value.isBatchExecuting) {
            transientState.update { it.copy(activeBatchId = null) }
        }
    }

    fun consumeLastCompletedNavigation() {
        transientState.update { it.copy(lastCompletedAnalysisId = null) }
    }

    fun dismissBanner() {
        transientState.update { it.copy(errorMessage = null, statusBanner = null) }
    }

    private data class TransientState(
        val activeImport: ImportProgress? = null,
        val pendingBatchPlan: BatchPlan? = null,
        val activeBatchId: String? = null,
        val activeBatchItemProgress: Pair<String, ImportProgress>? = null,
        val isBatchExecuting: Boolean = false,
        val errorMessage: String? = null,
        val statusBanner: String? = null,
        val lastCompletedAnalysisId: String? = null
    )

    companion object {
        fun factory(
            fileRepository: FileAnalysisRepository,
            settingsRepository: SettingsRepository,
            importAndAnalyzeFile: ImportAndAnalyzeFileUseCase,
            deleteFileSample: DeleteFileSampleUseCase,
            inspectFileWorkbench: InspectFileWorkbenchUseCase? = null,
            readFileHexPage: ReadFileHexPageUseCase? = null,
            runDeepApkAnalysis: RunDeepApkAnalysisUseCase? = null,
            batchScanRepository: BatchScanRepository? = null,
            prepareBatchPlan: PrepareBatchPlanUseCase? = null,
            runBatchFileScan: RunBatchFileScanUseCase? = null
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                FileSleuthViewModel(
                    fileRepository = fileRepository,
                    settingsRepository = settingsRepository,
                    importAndAnalyzeFile = importAndAnalyzeFile,
                    deleteFileSample = deleteFileSample,
                    inspectFileWorkbench = inspectFileWorkbench,
                    readFileHexPage = readFileHexPage,
                    runDeepApkAnalysis = runDeepApkAnalysis,
                    batchScanRepository = batchScanRepository,
                    prepareBatchPlan = prepareBatchPlan,
                    runBatchFileScan = runBatchFileScan
                ) as T
        }
    }
}
