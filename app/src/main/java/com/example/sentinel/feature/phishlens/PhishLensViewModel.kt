package com.example.sentinel.feature.phishlens

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.QrImageDecoder
import com.example.sentinel.domain.repository.NoOpOperationRecorder
import com.example.sentinel.domain.repository.OperationRecorder
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.DeleteUrlScanUseCase
import com.example.sentinel.domain.usecase.ObserveUrlScansUseCase
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.url.QrPayloadInspection
import com.example.sentinel.engine.url.QrPayloadParser
import com.example.sentinel.engine.url.UrlScanRecord
import com.example.sentinel.engine.url.UrlScanSource
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.onStart
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class PhishLensMode(val label: String, val testTag: String) {
    LINK("Check a link", "phishlens_mode_link"),
    QR("Inspect QR payload", "phishlens_mode_qr")
}

data class PhishLensUiState(
    val mode: PhishLensMode = PhishLensMode.LINK,
    val urlInput: String = "",
    val qrInput: String = "",
    val inputSource: UrlScanSource = UrlScanSource.MANUAL_INPUT,
    val activeScan: UrlScanRecord? = null,
    val activeQrInspection: QrPayloadInspection? = null,
    val recentScans: List<UrlScanRecord> = emptyList(),
    val isChecking: Boolean = false,
    val isLiveFetching: Boolean = false,
    val errorMessage: String? = null,
    val statusBanner: String? = null
)

class PhishLensViewModel(
    private val analyzeUrl: AnalyzeUrlUseCase,
    observeUrlScans: ObserveUrlScansUseCase,
    private val deleteUrlScan: DeleteUrlScanUseCase,
    private val qrImageDecoder: QrImageDecoder? = null,
    private val operationRecorder: OperationRecorder = NoOpOperationRecorder
) : ViewModel() {

    private val localState = MutableStateFlow(LocalState())

    val uiState: StateFlow<PhishLensUiState> = combine(
        observeUrlScans(limit = 50).onStart { emit(emptyList()) },
        localState
    ) { recent, local ->
        PhishLensUiState(
            mode = local.mode,
            urlInput = local.urlInput,
            qrInput = local.qrInput,
            inputSource = local.inputSource,
            activeScan = local.activeScan,
            activeQrInspection = local.activeQrInspection,
            recentScans = recent,
            isChecking = local.isChecking,
            isLiveFetching = local.isLiveFetching,
            errorMessage = local.errorMessage,
            statusBanner = local.statusBanner
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = PhishLensUiState()
    )

    fun setMode(mode: PhishLensMode) {
        localState.update { it.copy(mode = mode, errorMessage = null) }
    }

    fun onUrlInputChange(value: String, source: UrlScanSource = UrlScanSource.MANUAL_INPUT) {
        localState.update {
            it.copy(
                urlInput = value,
                inputSource = source,
                errorMessage = null
            )
        }
    }

    fun prefillLink(url: String, source: UrlScanSource) {
        localState.update {
            it.copy(
                mode = PhishLensMode.LINK,
                urlInput = url,
                inputSource = source,
                errorMessage = null,
                statusBanner = when (source) {
                    UrlScanSource.SHARE_INTENT -> "Shared link loaded. Tap 'Check link' to inspect offline—nothing has been opened."
                    UrlScanSource.FILE_IOC -> "Extracted link loaded from file check. Tap 'Check link' to inspect offline."
                    else -> null
                }
            )
        }
    }

    fun onQrInputChange(value: String) {
        localState.update { it.copy(qrInput = value, errorMessage = null) }
    }

    fun inspectQrPayload() {
        val raw = localState.value.qrInput.trim()
        if (raw.isEmpty()) {
            localState.update { it.copy(errorMessage = "Paste or enter a QR code payload to inspect.") }
            return
        }
        onQrPayloadScanned(rawPayload = raw, sourceLabel = "manual text")
    }

    fun onQrPayloadScanned(rawPayload: String, sourceLabel: String = "camera") {
        val trimmed = rawPayload.trim()
        if (trimmed.isEmpty()) {
            localState.update { it.copy(errorMessage = "Scanned QR code contained no readable text.") }
            return
        }
        val inspection = QrPayloadParser.inspect(trimmed)
        localState.update {
            it.copy(
                mode = PhishLensMode.QR,
                qrInput = inspection.rawPayload,
                activeQrInspection = inspection,
                errorMessage = null,
                statusBanner = "Decoded ${inspection.type.displayName.lowercase()} from $sourceLabel safely without taking any action."
            )
        }
        viewModelScope.launch {
            val handle = operationRecorder.startOperation(
                operationType = OperationType.QR_ANALYSIS,
                sourceModule = SourceModule.URL,
                trigger = OperationTrigger.USER_ACTION,
                subjectKind = "QR_PAYLOAD",
                summaryCode = "QR_DECODED",
                summaryText = "QR payload (${inspection.type.name}) decoded from $sourceLabel."
            )
            operationRecorder.completeOperation(
                handle = handle,
                summaryCode = "QR_INSPECTION_COMPLETE",
                summaryText = "Safely previewed ${inspection.type.displayName} from $sourceLabel (no automatic action taken).",
                checksRunCount = 1
            )
        }
    }

    fun decodeQrFromImageUri(uriString: String) {
        val decoder = qrImageDecoder
        if (decoder == null) {
            localState.update { it.copy(errorMessage = "QR image decoding is unavailable in this runtime.") }
            return
        }
        localState.update { it.copy(isChecking = true, errorMessage = null, statusBanner = null) }
        viewModelScope.launch {
            when (val res = decoder.decodeQrFromImageUri(uriString)) {
                is Outcome.Success -> {
                    val payload = res.value
                    localState.update { it.copy(isChecking = false) }
                    if (payload.isNullOrBlank()) {
                        localState.update {
                            it.copy(
                                mode = PhishLensMode.QR,
                                errorMessage = "No readable QR code was found in the selected image."
                            )
                        }
                    } else {
                        onQrPayloadScanned(rawPayload = payload, sourceLabel = "selected image")
                    }
                }
                is Outcome.Failure -> {
                    localState.update {
                        it.copy(
                            isChecking = false,
                            mode = PhishLensMode.QR,
                            errorMessage = res.error.userMessage
                        )
                    }
                }
            }
        }
    }

    fun analyzeCurrentLinkOffline() {
        runAnalysis(allowSafeFetch = false)
    }

    fun analyzeCurrentLinkWithSafeFetch() {
        runAnalysis(allowSafeFetch = true)
    }

    private fun runAnalysis(allowSafeFetch: Boolean) {
        val current = localState.value
        val target = current.urlInput.trim()
        if (target.isEmpty()) {
            localState.update { it.copy(errorMessage = "Enter or paste a link first.") }
            return
        }
        if (current.isChecking) return

        localState.update {
            it.copy(
                isChecking = true,
                isLiveFetching = allowSafeFetch,
                errorMessage = null,
                statusBanner = null
            )
        }
        viewModelScope.launch {
            when (val outcome = analyzeUrl(target, current.inputSource, allowSafeFetch)) {
                is Outcome.Success -> {
                    localState.update {
                        it.copy(
                            activeScan = outcome.value,
                            isChecking = false,
                            isLiveFetching = false,
                            errorMessage = null,
                            statusBanner = if (allowSafeFetch) {
                                "Completed offline + opt-in live destination check."
                            } else {
                                "Completed offline link check."
                            }
                        )
                    }
                }
                is Outcome.Failure -> {
                    localState.update {
                        it.copy(
                            isChecking = false,
                            isLiveFetching = false,
                            errorMessage = outcome.error.userMessage
                        )
                    }
                }
            }
        }
    }

    fun selectScan(scan: UrlScanRecord) {
        localState.update {
            it.copy(
                mode = PhishLensMode.LINK,
                activeScan = scan,
                urlInput = scan.normalizedUrl,
                errorMessage = null
            )
        }
    }

    fun selectScanById(scanId: String) {
        val found = uiState.value.recentScans.firstOrNull { it.id == scanId }
        if (found != null) {
            selectScan(found)
        } else {
            setMode(PhishLensMode.LINK)
        }
    }

    fun deleteScan(scanId: String) {
        viewModelScope.launch {
            deleteUrlScan(scanId)
            localState.update { state ->
                state.copy(
                    activeScan = if (state.activeScan?.id == scanId) null else state.activeScan,
                    statusBanner = "Link check removed."
                )
            }
        }
    }

    fun dismissBanner() {
        localState.update { it.copy(errorMessage = null, statusBanner = null) }
    }

    private data class LocalState(
        val mode: PhishLensMode = PhishLensMode.LINK,
        val urlInput: String = "",
        val qrInput: String = "",
        val inputSource: UrlScanSource = UrlScanSource.MANUAL_INPUT,
        val activeScan: UrlScanRecord? = null,
        val activeQrInspection: QrPayloadInspection? = null,
        val isChecking: Boolean = false,
        val isLiveFetching: Boolean = false,
        val errorMessage: String? = null,
        val statusBanner: String? = null
    )

    companion object {
        fun factory(
            analyzeUrl: AnalyzeUrlUseCase,
            observeUrlScans: ObserveUrlScansUseCase,
            deleteUrlScan: DeleteUrlScanUseCase,
            qrImageDecoder: QrImageDecoder? = null,
            operationRecorder: OperationRecorder = NoOpOperationRecorder
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                PhishLensViewModel(
                    analyzeUrl = analyzeUrl,
                    observeUrlScans = observeUrlScans,
                    deleteUrlScan = deleteUrlScan,
                    qrImageDecoder = qrImageDecoder,
                    operationRecorder = operationRecorder
                ) as T
        }
    }
}
