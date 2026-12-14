package com.example.sentinel.domain.platform

import com.example.sentinel.engine.file.ApkDeepAnalysisReport

/**
 * Isolated-process APK deep static analysis contract (Audit C-04).
 *
 * Implementations MUST run deep ZIP/AXML/DEX/signature parsing ONLY inside an
 * `android:isolatedProcess="true"` service via read-only file descriptor IPC.
 * Implementations MUST NEVER silently fall back to main-process parsing.
 */
interface IsolatedApkAnalyzer {
    suspend fun analyzeInIsolatedProcess(
        quarantineRelativePath: String,
        declaredFileName: String? = null,
        timeoutMs: Long = DEFAULT_TIMEOUT_MS
    ): IsolatedApkAnalysisOutcome

    companion object {
        const val DEFAULT_TIMEOUT_MS: Long = 15_000L
    }
}

sealed interface IsolatedApkAnalysisOutcome {
    data class Completed(val report: ApkDeepAnalysisReport) : IsolatedApkAnalysisOutcome

    data class Unavailable(
        val reasonCode: String,
        val userMessage: String
    ) : IsolatedApkAnalysisOutcome

    data class TimedOut(val timeoutMs: Long) : IsolatedApkAnalysisOutcome

    data class Crashed(val reason: String) : IsolatedApkAnalysisOutcome
}
