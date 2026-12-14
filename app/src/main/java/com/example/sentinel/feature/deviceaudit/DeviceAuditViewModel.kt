package com.example.sentinel.feature.deviceaudit

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.repository.DeviceAuditRepository
import com.example.sentinel.domain.usecase.ObserveDeviceAuditHistoryUseCase
import com.example.sentinel.domain.usecase.ObserveLatestDeviceAuditUseCase
import com.example.sentinel.domain.usecase.RunDeviceAuditUseCase
import com.example.sentinel.engine.device.DeviceAuditComparisonCalculator
import com.example.sentinel.engine.device.DeviceAuditComparisonSummary
import com.example.sentinel.engine.device.DeviceAuditRecord
import com.example.sentinel.engine.device.DeviceAuditSummary
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

enum class DeviceAppFilter(val label: String, val testTag: String) {
    ALL("All apps", "device_filter_all"),
    USER_ONLY("Downloaded", "device_filter_user"),
    SPECIAL_ACCESS("Special access", "device_filter_special"),
    SENSITIVE_PERMS("Sensitive permissions", "device_filter_sensitive")
}

data class DeviceAuditUiState(
    val activeAudit: DeviceAuditRecord? = null,
    val comparison: DeviceAuditComparisonSummary? = null,
    val history: List<DeviceAuditSummary> = emptyList(),
    val selectedAuditId: String? = null,
    val isRunning: Boolean = false,
    val errorMessage: String? = null,
    val statusMessage: String? = null
)

@OptIn(ExperimentalCoroutinesApi::class)
class DeviceAuditViewModel(
    private val runDeviceAudit: RunDeviceAuditUseCase,
    observeLatestAudit: ObserveLatestDeviceAuditUseCase,
    observeAuditHistory: ObserveDeviceAuditHistoryUseCase,
    private val repository: DeviceAuditRepository
) : ViewModel() {

    private val selectedAuditId = MutableStateFlow<String?>(null)
    private val isRunning = MutableStateFlow(false)
    private val errorMessage = MutableStateFlow<String?>(null)
    private val statusMessage = MutableStateFlow<String?>(null)

    private val activeAuditFlow = selectedAuditId.flatMapLatest { id ->
        if (id == null) {
            observeLatestAudit()
        } else {
            repository.observeAuditById(id)
        }
    }

    private val activeAuditPairFlow = activeAuditFlow.flatMapLatest { active ->
        if (active == null) {
            flowOf(null to null)
        } else {
            repository.observePreviousAudit(active.completedAtUtcMs).map { prev ->
                active to prev
            }
        }
    }

    val uiState: StateFlow<DeviceAuditUiState> = combine(
        activeAuditPairFlow,
        observeAuditHistory(limit = 10),
        selectedAuditId,
        isRunning,
        errorMessage,
        statusMessage
    ) { values ->
        @Suppress("UNCHECKED_CAST")
        val pair = values[0] as Pair<DeviceAuditRecord?, DeviceAuditRecord?>
        val active = pair.first
        val previous = pair.second
        val comparison = active?.let { DeviceAuditComparisonCalculator.compare(current = it, previous = previous) }
        DeviceAuditUiState(
            activeAudit = active,
            comparison = comparison,
            history = values[1] as List<DeviceAuditSummary>,
            selectedAuditId = values[2] as String?,
            isRunning = values[3] as Boolean,
            errorMessage = values[4] as String?,
            statusMessage = values[5] as String?
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = DeviceAuditUiState()
    )

    fun runAudit() {
        if (isRunning.value) return
        viewModelScope.launch {
            isRunning.value = true
            errorMessage.value = null
            statusMessage.value = null
            when (val outcome = runDeviceAudit()) {
                is Outcome.Success -> {
                    selectedAuditId.value = null // Focus latest audit
                    val appsCount = outcome.value.apps.size
                    statusMessage.value = "Device check completed · Reviewed $appsCount visible app(s)."
                }
                is Outcome.Failure -> {
                    errorMessage.value = outcome.error.userMessage
                }
            }
            isRunning.value = false
        }
    }

    fun selectAudit(auditId: String?) {
        selectedAuditId.value = auditId
    }

    fun observeAudit(auditId: String): StateFlow<DeviceAuditRecord?> =
        repository.observeAuditById(auditId).stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5_000),
            initialValue = null
        )

    fun dismissBanner() {
        errorMessage.value = null
        statusMessage.value = null
    }

    companion object {
        fun factory(
            runDeviceAudit: RunDeviceAuditUseCase,
            observeLatestAudit: ObserveLatestDeviceAuditUseCase,
            observeAuditHistory: ObserveDeviceAuditHistoryUseCase,
            repository: DeviceAuditRepository
        ): ViewModelProvider.Factory =
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : ViewModel> create(modelClass: Class<T>): T =
                    DeviceAuditViewModel(
                        runDeviceAudit = runDeviceAudit,
                        observeLatestAudit = observeLatestAudit,
                        observeAuditHistory = observeAuditHistory,
                        repository = repository
                    ) as T
            }
    }
}
