package com.example.sentinel.data.local.datastore

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.sentinel.domain.entity.AppSettings
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.model.ThemePreference
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map

private val Context.sentinelSettingsDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "sentinel_settings"
)

class DataStoreSettingsRepository(
    private val dataStore: DataStore<Preferences>
) : SettingsRepository {

    constructor(context: Context) : this(context.applicationContext.sentinelSettingsDataStore)

    private object Keys {
        val IMPORT_CAP_MIB = intPreferencesKey("import_cap_mib")
        val QUARANTINE_RETENTION_DAYS = intPreferencesKey("quarantine_retention_days")
        val THEME_PREFERENCE = stringPreferencesKey("theme_preference")
        val DEBUG_LOGGING_ENABLED = booleanPreferencesKey("debug_logging_enabled")
        val DYNAMIC_COLOR_ENABLED = booleanPreferencesKey("dynamic_color_enabled")
        val DIAGNOSTIC_PROBE = stringPreferencesKey("_sentinel_diag_probe")
    }

    override val settings: Flow<AppSettings> = dataStore.data.map { prefs ->
        val capMiB = (prefs[Keys.IMPORT_CAP_MIB] ?: ResourceBudget.DEFAULT_IMPORT_CAP_MIB)
            .coerceIn(ResourceBudget.MIN_IMPORT_CAP_MIB, ResourceBudget.HARD_IMPORT_CAP_MIB)
        val retentionDays = (prefs[Keys.QUARANTINE_RETENTION_DAYS] ?: AppSettings.DEFAULT_QUARANTINE_RETENTION_DAYS)
            .coerceIn(AppSettings.MIN_QUARANTINE_RETENTION_DAYS, AppSettings.MAX_QUARANTINE_RETENTION_DAYS)
        val theme = prefs[Keys.THEME_PREFERENCE]
            ?.let { raw -> ThemePreference.entries.firstOrNull { it.name == raw } }
            ?: ThemePreference.DARK
        val debugLogging = prefs[Keys.DEBUG_LOGGING_ENABLED] ?: false
        val dynamicColor = prefs[Keys.DYNAMIC_COLOR_ENABLED] ?: false

        AppSettings(
            importCapMiB = capMiB,
            quarantineRetentionDays = retentionDays,
            themePreference = theme,
            debugLoggingEnabled = debugLogging,
            dynamicColorEnabled = dynamicColor
        )
    }

    override suspend fun setImportCapMiB(capMiB: Int) {
        val clamped = capMiB.coerceIn(ResourceBudget.MIN_IMPORT_CAP_MIB, ResourceBudget.HARD_IMPORT_CAP_MIB)
        dataStore.edit { it[Keys.IMPORT_CAP_MIB] = clamped }
    }

    override suspend fun setQuarantineRetentionDays(days: Int) {
        val clamped = days.coerceIn(AppSettings.MIN_QUARANTINE_RETENTION_DAYS, AppSettings.MAX_QUARANTINE_RETENTION_DAYS)
        dataStore.edit { it[Keys.QUARANTINE_RETENTION_DAYS] = clamped }
    }

    override suspend fun setThemePreference(preference: ThemePreference) {
        dataStore.edit { it[Keys.THEME_PREFERENCE] = preference.name }
    }

    override suspend fun setDebugLoggingEnabled(enabled: Boolean) {
        dataStore.edit { it[Keys.DEBUG_LOGGING_ENABLED] = enabled }
    }

    override suspend fun setDynamicColorEnabled(enabled: Boolean) {
        dataStore.edit { it[Keys.DYNAMIC_COLOR_ENABLED] = enabled }
    }

    override suspend fun runDiagnosticProbe(): Boolean {
        val token = "probe_${System.nanoTime()}"
        return try {
            dataStore.edit { it[Keys.DIAGNOSTIC_PROBE] = token }
            val readBack = dataStore.data.first()[Keys.DIAGNOSTIC_PROBE]
            dataStore.edit { it.remove(Keys.DIAGNOSTIC_PROBE) }
            readBack == token
        } catch (ce: kotlinx.coroutines.CancellationException) {
            kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                runCatching { dataStore.edit { it.remove(Keys.DIAGNOSTIC_PROBE) } }
            }
            throw ce
        } catch (t: Throwable) {
            if (com.example.sentinel.engine.diagnostics.DiagnosticRedactor.isFatalError(t)) throw t
            runCatching { dataStore.edit { it.remove(Keys.DIAGNOSTIC_PROBE) } }
            false
        }
    }

    override suspend fun resetToDefaults() {
        dataStore.edit { it.clear() }
    }
}
