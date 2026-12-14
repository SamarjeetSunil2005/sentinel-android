package com.example.sentinel.feature.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.repository.AuditLogRepository
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.domain.usecase.WipeAllDataUseCase
import com.example.sentinel.engine.model.ThemePreference
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

data class SettingsUiState(
    val settings: AppSettings = AppSettings(),
    val statusMessage: String? = null
)

class SettingsViewModel(
    private val settingsRepository: SettingsRepository,
    private val wipeAllData: WipeAllDataUseCase,
    private val auditLogRepository: AuditLogRepository? = null
) : ViewModel() {

    private val statusMessage = MutableStateFlow<String?>(null)

    val uiState: StateFlow<SettingsUiState> = combine(
        settingsRepository.settings,
        statusMessage
    ) { settings, msg ->
        SettingsUiState(settings = settings, statusMessage = msg)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5_000),
        initialValue = SettingsUiState()
    )

    fun setImportCapMiB(capMiB: Int) {
        viewModelScope.launch {
            settingsRepository.setImportCapMiB(capMiB)
            runCatching {
                auditLogRepository?.append(
                    actor = "USER",
                    action = "IMPORT_CAP_UPDATED",
                    targetKind = "SETTINGS",
                    targetId = "import_cap_mib",
                    details = mapOf("importCapMiB" to capMiB)
                )
            }
        }
    }

    fun setQuarantineRetentionDays(days: Int) {
        viewModelScope.launch {
            settingsRepository.setQuarantineRetentionDays(days)
            runCatching {
                auditLogRepository?.append(
                    actor = "USER",
                    action = "RETENTION_POLICY_UPDATED",
                    targetKind = "SETTINGS",
                    targetId = "quarantine_retention_days",
                    details = mapOf("retentionDays" to days)
                )
            }
        }
    }

    fun setThemePreference(preference: ThemePreference) {
        viewModelScope.launch {
            settingsRepository.setThemePreference(preference)
        }
    }

    fun setDynamicColorEnabled(enabled: Boolean) {
        viewModelScope.launch {
            settingsRepository.setDynamicColorEnabled(enabled)
        }
    }

    fun performCompleteWipe() {
        viewModelScope.launch {
            when (val result = wipeAllData()) {
                is Outcome.Success -> {
                    val report = result.value
                    statusMessage.value =
                        "All local SENTINEL data has been deleted (${report.quarantineFilesDeleted} temporary file(s) removed)."
                }
                is Outcome.Failure -> {
                    statusMessage.value = result.error.userMessage
                }
            }
        }
    }

    fun clearStatusMessage() {
        statusMessage.value = null
    }

    companion object {
        fun factory(
            settingsRepository: SettingsRepository,
            wipeAllData: WipeAllDataUseCase,
            auditLogRepository: AuditLogRepository? = null
        ): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T =
                SettingsViewModel(settingsRepository, wipeAllData, auditLogRepository) as T
        }
    }
}
