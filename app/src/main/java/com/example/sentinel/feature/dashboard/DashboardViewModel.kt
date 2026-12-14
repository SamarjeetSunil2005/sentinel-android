package com.example.sentinel.feature.dashboard

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.domain.entity.DashboardSummary
import com.example.sentinel.domain.usecase.ObserveActivityTrendUseCase
import com.example.sentinel.domain.usecase.ObserveDashboardSummaryUseCase
import com.example.sentinel.engine.analytics.ActivityTrendRange
import com.example.sentinel.engine.analytics.ActivityTrendReport
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn

data class DashboardUiState(
    val isLoading: Boolean = true,
    val summary: DashboardSummary? = null,
    val selectedTrendRange: ActivityTrendRange = ActivityTrendRange.SEVEN_DAYS,
    val activityTrend: ActivityTrendReport? = null,
    val trendErrorMessage: String? = null,
    val selectedTrendDayIso: String? = null
)

@OptIn(ExperimentalCoroutinesApi::class)
class DashboardViewModel(
    observeDashboardSummary: ObserveDashboardSummaryUseCase,
    observeActivityTrend: ObserveActivityTrendUseCase? = null
) : ViewModel() {

    private val selectedRange = MutableStateFlow(ActivityTrendRange.SEVEN_DAYS)
    private val selectedDayIso = MutableStateFlow<String?>(null)

    private data class TrendResult(
        val report: ActivityTrendReport? = null,
        val errorMessage: String? = null
    )

    private val trendFlow = selectedRange.flatMapLatest { range ->
        if (observeActivityTrend == null) {
            flowOf(TrendResult())
        } else {
            observeActivityTrend(range)
                .map { TrendResult(report = it, errorMessage = null) }
                .catch {
                    emit(
                        TrendResult(
                            report = null,
                            errorMessage = "Could not load local activity history right now."
                        )
                    )
                }
        }
    }

    val uiState: StateFlow<DashboardUiState> = combine(
        observeDashboardSummary(),
        selectedRange,
        trendFlow,
        selectedDayIso
    ) { summary, range, trend, dayIso ->
        val validDayIso = dayIso?.takeIf { iso ->
            trend.report?.buckets?.any { it.localDateIso == iso } == true
        }
        DashboardUiState(
            isLoading = false,
            summary = summary,
            selectedTrendRange = range,
            activityTrend = trend.report,
            trendErrorMessage = trend.errorMessage,
            selectedTrendDayIso = validDayIso
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = DashboardUiState(isLoading = true)
    )

    fun selectTrendRange(range: ActivityTrendRange) {
        if (selectedRange.value != range) {
            selectedRange.value = range
            selectedDayIso.value = null
        }
    }

    fun selectTrendDay(localDateIso: String) {
        selectedDayIso.value = if (selectedDayIso.value == localDateIso) null else localDateIso
    }

    companion object {
        fun factory(
            useCase: ObserveDashboardSummaryUseCase,
            observeActivityTrend: ObserveActivityTrendUseCase? = null
        ): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T =
                    DashboardViewModel(useCase, observeActivityTrend) as T
            }
    }
}
