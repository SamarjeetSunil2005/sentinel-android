package com.example.sentinel.feature.cases

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.repository.CaseRepository
import com.example.sentinel.domain.usecase.ExportCaseReportUseCase
import com.example.sentinel.engine.cases.CaseDetailRecord
import com.example.sentinel.engine.cases.CaseExportFormat
import com.example.sentinel.engine.cases.CaseExportResult
import com.example.sentinel.engine.cases.displayLabel
import com.example.sentinel.engine.model.CaseStatus
import com.example.sentinel.engine.model.Severity
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class CaseDetailUiState(
    val detail: CaseDetailRecord? = null,
    val isBusy: Boolean = false,
    val statusBanner: String? = null,
    val errorMessage: String? = null,
    val lastExport: CaseExportResult? = null,
    val deleted: Boolean = false
)

@OptIn(ExperimentalCoroutinesApi::class)
class CaseDetailViewModel(
    private val caseRepository: CaseRepository,
    private val exportCaseReport: ExportCaseReportUseCase? = null
) : ViewModel() {

    private val activeCaseId = MutableStateFlow<String?>(null)
    private val transientState = MutableStateFlow(TransientCaseDetailState())

    private val detailFlow = activeCaseId.flatMapLatest { id ->
        if (id.isNullOrBlank()) flowOf(null) else caseRepository.observeCaseDetail(id)
    }

    val uiState: StateFlow<CaseDetailUiState> = combine(
        detailFlow,
        transientState
    ) { detail, transient ->
        CaseDetailUiState(
            detail = detail,
            isBusy = transient.isBusy,
            statusBanner = transient.statusBanner,
            errorMessage = transient.errorMessage,
            lastExport = transient.lastExport,
            deleted = transient.deleted
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = CaseDetailUiState()
    )

    fun loadCase(caseId: String) {
        if (activeCaseId.value != caseId) {
            transientState.value = TransientCaseDetailState()
            activeCaseId.value = caseId
        }
    }

    fun updateStatus(newStatus: CaseStatus) {
        val id = activeCaseId.value ?: return
        viewModelScope.launch {
            transientState.update { it.copy(isBusy = true, errorMessage = null, statusBanner = null) }
            when (val res = caseRepository.updateCaseStatus(id, newStatus)) {
                is Outcome.Success -> transientState.update {
                    it.copy(
                        isBusy = false,
                        statusBanner = "Case status changed to ${newStatus.displayLabel()}."
                    )
                }
                is Outcome.Failure -> transientState.update {
                    it.copy(isBusy = false, errorMessage = res.error.userMessage)
                }
            }
        }
    }

    fun updateDetails(title: String, severity: Severity, summary: String?) {
        val id = activeCaseId.value ?: return
        viewModelScope.launch {
            transientState.update { it.copy(isBusy = true, errorMessage = null, statusBanner = null) }
            when (val res = caseRepository.updateCaseDetails(id, title, severity, summary)) {
                is Outcome.Success -> transientState.update {
                    it.copy(isBusy = false, statusBanner = "Case details updated.")
                }
                is Outcome.Failure -> transientState.update {
                    it.copy(isBusy = false, errorMessage = res.error.userMessage)
                }
            }
        }
    }

    fun appendNote(body: String, supersedesNoteId: Long? = null) {
        val id = activeCaseId.value ?: return
        viewModelScope.launch {
            transientState.update { it.copy(isBusy = true, errorMessage = null, statusBanner = null) }
            when (val res = caseRepository.appendNote(id, body, supersedesNoteId)) {
                is Outcome.Success -> transientState.update {
                    it.copy(
                        isBusy = false,
                        statusBanner = if (supersedesNoteId == null) {
                            "Note added to case timeline."
                        } else {
                            "Correction saved (original note preserved in history)."
                        }
                    )
                }
                is Outcome.Failure -> transientState.update {
                    it.copy(isBusy = false, errorMessage = res.error.userMessage)
                }
            }
        }
    }

    fun removeItem(caseItemId: Long) {
        val id = activeCaseId.value ?: return
        viewModelScope.launch {
            transientState.update { it.copy(isBusy = true, errorMessage = null, statusBanner = null) }
            when (val res = caseRepository.removeItemFromCase(id, caseItemId)) {
                is Outcome.Success -> transientState.update {
                    it.copy(
                        isBusy = false,
                        statusBanner = "Removed item from case. Original scan record was kept."
                    )
                }
                is Outcome.Failure -> transientState.update {
                    it.copy(isBusy = false, errorMessage = res.error.userMessage)
                }
            }
        }
    }

    fun exportReport(format: CaseExportFormat) {
        val id = activeCaseId.value ?: return
        val exporter = exportCaseReport ?: return
        viewModelScope.launch {
            transientState.update { it.copy(isBusy = true, errorMessage = null, statusBanner = null) }
            when (val res = exporter(id, format)) {
                is Outcome.Success -> transientState.update {
                    it.copy(
                        isBusy = false,
                        lastExport = res.value,
                        statusBanner = "${format.displayLabel} report prepared (${res.value.fileName})."
                    )
                }
                is Outcome.Failure -> transientState.update {
                    it.copy(isBusy = false, errorMessage = res.error.userMessage)
                }
            }
        }
    }

    fun consumeLastExport() {
        transientState.update { it.copy(lastExport = null) }
    }

    fun deleteCase() {
        val id = activeCaseId.value ?: return
        viewModelScope.launch {
            transientState.update { it.copy(isBusy = true, errorMessage = null) }
            when (val res = caseRepository.deleteCase(id)) {
                is Outcome.Success -> transientState.update {
                    it.copy(isBusy = false, deleted = true)
                }
                is Outcome.Failure -> transientState.update {
                    it.copy(isBusy = false, errorMessage = res.error.userMessage)
                }
            }
        }
    }

    fun dismissBanner() {
        transientState.update { it.copy(statusBanner = null, errorMessage = null) }
    }

    private data class TransientCaseDetailState(
        val isBusy: Boolean = false,
        val statusBanner: String? = null,
        val errorMessage: String? = null,
        val lastExport: CaseExportResult? = null,
        val deleted: Boolean = false
    )

    companion object {
        fun factory(
            caseRepository: CaseRepository,
            exportCaseReport: ExportCaseReportUseCase? = null
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                CaseDetailViewModel(
                    caseRepository = caseRepository,
                    exportCaseReport = exportCaseReport
                ) as T
        }
    }
}
