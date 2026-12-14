package com.example.sentinel.feature.watchlist

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.repository.WatchlistRepository
import com.example.sentinel.domain.usecase.AddToWatchlistUseCase
import com.example.sentinel.domain.usecase.VerifyWatchlistEntryUseCase
import com.example.sentinel.engine.file.WatchlistEntryRecord
import com.example.sentinel.engine.file.WatchlistOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class WatchlistUiState(
    val entries: List<WatchlistEntryRecord> = emptyList(),
    val isAdding: Boolean = false,
    val verifyingEntryId: String? = null,
    val statusBanner: String? = null,
    val errorBanner: String? = null
)

class WatchlistViewModel(
    private val watchlistRepository: WatchlistRepository,
    private val addToWatchlist: AddToWatchlistUseCase,
    private val verifyWatchlistEntry: VerifyWatchlistEntryUseCase
) : ViewModel() {

    private data class TransientState(
        val isAdding: Boolean = false,
        val verifyingEntryId: String? = null,
        val statusBanner: String? = null,
        val errorBanner: String? = null
    )

    private val transient = MutableStateFlow(TransientState())
    private var activeVerifyJob: Job? = null

    val uiState: StateFlow<WatchlistUiState> = combine(
        watchlistRepository.observeEntries(),
        transient
    ) { entries, state ->
        WatchlistUiState(
            entries = entries,
            isAdding = state.isAdding,
            verifyingEntryId = state.verifyingEntryId,
            statusBanner = state.statusBanner,
            errorBanner = state.errorBanner
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000L),
        initialValue = WatchlistUiState()
    )

    fun addFromAnalysis(record: FileAnalysisRecord, onAdded: (String) -> Unit = {}) {
        viewModelScope.launch {
            transient.update { it.copy(isAdding = true, errorBanner = null, statusBanner = null) }
            when (val res = addToWatchlist.addFromAnalysis(record)) {
                is Outcome.Success -> {
                    transient.update {
                        it.copy(
                            isAdding = false,
                            statusBanner = "Saved SHA-256 baseline for ${res.value.label}. No file bytes were copied."
                        )
                    }
                    onAdded(res.value.id)
                }
                is Outcome.Failure -> {
                    transient.update {
                        it.copy(isAdding = false, errorBanner = res.error.userMessage)
                    }
                }
            }
        }
    }

    fun addFromUri(uriString: String) {
        viewModelScope.launch {
            transient.update { it.copy(isAdding = true, errorBanner = null, statusBanner = null) }
            try {
                when (val res = addToWatchlist.addFromUri(uriString)) {
                    is Outcome.Success -> {
                        transient.update {
                            it.copy(
                                isAdding = false,
                                statusBanner = "Saved SHA-256 baseline for ${res.value.label}. Only the hash and metadata are stored."
                            )
                        }
                    }
                    is Outcome.Failure -> {
                        transient.update {
                            it.copy(isAdding = false, errorBanner = res.error.userMessage)
                        }
                    }
                }
            } catch (ce: CancellationException) {
                transient.update { it.copy(isAdding = false) }
                throw ce
            }
        }
    }

    fun verifyEntry(entryId: String, sourceUriOverride: String? = null) {
        activeVerifyJob?.cancel()
        activeVerifyJob = viewModelScope.launch {
            transient.update {
                it.copy(verifyingEntryId = entryId, errorBanner = null, statusBanner = null)
            }
            try {
                when (val res = verifyWatchlistEntry(entryId, sourceUriOverride)) {
                    is Outcome.Success -> {
                        val updated = res.value
                        val banner = when (updated.lastOutcome) {
                            WatchlistOutcome.UNCHANGED ->
                                "${updated.label}: Unchanged — SHA-256 matches the saved baseline."
                            WatchlistOutcome.CHANGED ->
                                "${updated.label}: Changed — file bytes differ from the saved baseline (change alone does not mean malware)."
                            WatchlistOutcome.UNABLE_TO_COMPARE ->
                                "${updated.label}: Unable to compare — pick the file again to re-verify."
                            WatchlistOutcome.BASELINE_ONLY ->
                                "${updated.label}: Baseline saved."
                        }
                        transient.update {
                            it.copy(verifyingEntryId = null, statusBanner = banner)
                        }
                    }
                    is Outcome.Failure -> {
                        transient.update {
                            it.copy(verifyingEntryId = null, errorBanner = res.error.userMessage)
                        }
                    }
                }
            } catch (ce: CancellationException) {
                transient.update {
                    it.copy(
                        verifyingEntryId = null,
                        statusBanner = "Integrity check cancelled before completion."
                    )
                }
                throw ce
            }
        }
    }

    fun cancelActiveVerification() {
        activeVerifyJob?.cancel()
        activeVerifyJob = null
        transient.update {
            it.copy(
                verifyingEntryId = null,
                statusBanner = "Integrity check cancelled before completion."
            )
        }
    }

    fun deleteEntry(entryId: String) {
        viewModelScope.launch {
            watchlistRepository.deleteEntry(entryId)
            transient.update {
                it.copy(statusBanner = "Removed baseline from watchlist.", errorBanner = null)
            }
        }
    }

    fun dismissBanner() {
        transient.update { it.copy(statusBanner = null, errorBanner = null) }
    }

    companion object {
        fun factory(
            watchlistRepository: WatchlistRepository,
            addToWatchlist: AddToWatchlistUseCase,
            verifyWatchlistEntry: VerifyWatchlistEntryUseCase
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                return WatchlistViewModel(
                    watchlistRepository = watchlistRepository,
                    addToWatchlist = addToWatchlist,
                    verifyWatchlistEntry = verifyWatchlistEntry
                ) as T
            }
        }
    }
}
