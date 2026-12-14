package com.example.sentinel.engine.diagnostics

/**
 * Stable machine-readable diagnostic error catalog (OBSERVABILITY_AND_LOGGING spec §11).
 * Never expose raw exception messages containing paths, URIs, or personal data as error codes.
 */
data class DiagnosticErrorDefinition(
    val code: String,
    val component: String,
    val stage: String,
    val userMessage: String,
    val technicalExplanation: String,
    val retryable: Boolean,
    val recoveryAction: String
)

object DiagnosticErrorCatalog {
    const val DB_OPEN_FAILED = "DB_OPEN_FAILED"
    const val DB_WRITE_FAILED = "DB_WRITE_FAILED"
    const val DB_MIGRATION_FAILED = "DB_MIGRATION_FAILED"
    const val LOG_WRITE_FAILED = "LOG_WRITE_FAILED"
    const val LOG_EXPORT_FAILED = "LOG_EXPORT_FAILED"
    const val OPERATION_INTERRUPTED = "OPERATION_INTERRUPTED"

    const val FS_SOURCE_PERMISSION_DENIED = "FS_SOURCE_PERMISSION_DENIED"
    const val FS_SOURCE_UNAVAILABLE = "FS_SOURCE_UNAVAILABLE"
    const val FS_IMPORT_LIMIT_EXCEEDED = "FS_IMPORT_LIMIT_EXCEEDED"
    const val FS_QUARANTINE_WRITE_FAILED = "FS_QUARANTINE_WRITE_FAILED"
    const val FS_HASH_FAILED = "FS_HASH_FAILED"
    const val FS_TYPE_DETECTION_FAILED = "FS_TYPE_DETECTION_FAILED"
    const val FS_ANALYSIS_FAILED = "FS_ANALYSIS_FAILED"
    const val FS_RESULT_PERSISTENCE_FAILED = "FS_RESULT_PERSISTENCE_FAILED"
    const val FS_OPERATION_CANCELLED = "FS_OPERATION_CANCELLED"
    const val FS_ISOLATED_PARSER_UNAVAILABLE = "FS_ISOLATED_PARSER_UNAVAILABLE"
    const val FS_ISOLATED_PARSER_TIMEOUT = "FS_ISOLATED_PARSER_TIMEOUT"
    const val FS_ISOLATED_PARSER_CRASHED = "FS_ISOLATED_PARSER_CRASHED"

    const val DEVICE_PACKAGE_VISIBILITY_PARTIAL = "DEVICE_PACKAGE_VISIBILITY_PARTIAL"
    const val DEVICE_CHECK_UNOBSERVABLE = "DEVICE_CHECK_UNOBSERVABLE"
    const val DEVICE_AUDIT_FAILED = "DEVICE_AUDIT_FAILED"

    const val URL_INVALID_INPUT = "URL_INVALID_INPUT"
    const val URL_FETCH_BLOCKED_BY_POLICY = "URL_FETCH_BLOCKED_BY_POLICY"
    const val URL_FETCH_TIMEOUT = "URL_FETCH_TIMEOUT"
    const val URL_PROVIDER_RATE_LIMITED = "URL_PROVIDER_RATE_LIMITED"
    const val URL_ANALYSIS_FAILED = "URL_ANALYSIS_FAILED"

    const val NETWATCH_PERMISSION_DENIED = "NETWATCH_PERMISSION_DENIED"
    const val NETWATCH_VPN_CONFLICT = "NETWATCH_VPN_CONFLICT"
    const val NETWATCH_SERVICE_REVOKED = "NETWATCH_SERVICE_REVOKED"
    const val NETWATCH_DNS_UPSTREAM_FAILED = "NETWATCH_DNS_UPSTREAM_FAILED"
    const val NETWATCH_OVERVIEW_FAILED = "NETWATCH_OVERVIEW_FAILED"

    const val SELF_TEST_CHECK_FAILED = "SELF_TEST_CHECK_FAILED"
    const val RETENTION_CLEANUP_FAILED = "RETENTION_CLEANUP_FAILED"
    const val UNEXPECTED_ERROR = "UNEXPECTED_ERROR"

    private val entries: Map<String, DiagnosticErrorDefinition> = listOf(
        DiagnosticErrorDefinition(
            code = DB_OPEN_FAILED,
            component = "storage.room",
            stage = "DATABASE_OPEN",
            userMessage = "Local database could not be opened.",
            technicalExplanation = "SQLite/Room database initialization or access failed.",
            retryable = true,
            recoveryAction = "Restart SENTINEL and run a diagnostic self-test."
        ),
        DiagnosticErrorDefinition(
            code = DB_WRITE_FAILED,
            component = "storage.room",
            stage = "ROOM_PERSISTENCE",
            userMessage = "Could not save records to local storage.",
            technicalExplanation = "Room write transaction failed due to storage or SQLite error.",
            retryable = true,
            recoveryAction = "Verify available device storage and retry the operation."
        ),
        DiagnosticErrorDefinition(
            code = DB_MIGRATION_FAILED,
            component = "storage.room",
            stage = "DATABASE_MIGRATION",
            userMessage = "Local database schema upgrade failed.",
            technicalExplanation = "Explicit Room migration encountered an unexpected schema state.",
            retryable = false,
            recoveryAction = "Export diagnostics if available or clear local data from Settings."
        ),
        DiagnosticErrorDefinition(
            code = LOG_WRITE_FAILED,
            component = "diagnostics.recorder",
            stage = "DIAGNOSTIC_LOG_WRITE",
            userMessage = "Some diagnostic trace details could not be saved.",
            technicalExplanation = "Optional diagnostic persistence failed while preserving core results.",
            retryable = true,
            recoveryAction = "Run retention cleanup or check free device storage."
        ),
        DiagnosticErrorDefinition(
            code = LOG_EXPORT_FAILED,
            component = "diagnostics.export",
            stage = "REPORT_EXPORT",
            userMessage = "Could not create diagnostic report file.",
            technicalExplanation = "Export serialization or temporary share file write failed.",
            retryable = true,
            recoveryAction = "Check available storage and try exporting again."
        ),
        DiagnosticErrorDefinition(
            code = OPERATION_INTERRUPTED,
            component = "diagnostics.recovery",
            stage = "PROCESS_ENDED_BEFORE_COMPLETION",
            userMessage = "An earlier operation did not finish before the app closed.",
            technicalExplanation = "Operation remained RUNNING or PENDING across process restart; exact cause (OS reclaim, force-stop, reboot, or crash) is unknown.",
            retryable = true,
            recoveryAction = "Re-run the check manually if you still need the result."
        ),
        DiagnosticErrorDefinition(
            code = FS_SOURCE_PERMISSION_DENIED,
            component = "filesleuth.import",
            stage = "SOURCE_OPEN",
            userMessage = "Permission was denied while opening the selected file.",
            technicalExplanation = "ContentResolver rejected read access for the chosen SAF document.",
            retryable = true,
            recoveryAction = "Select the file again through the Android file picker."
        ),
        DiagnosticErrorDefinition(
            code = FS_SOURCE_UNAVAILABLE,
            component = "filesleuth.import",
            stage = "SOURCE_OPEN",
            userMessage = "The selected file could not be opened or read.",
            technicalExplanation = "Document provider returned a missing stream, invalid URI, or read I/O error.",
            retryable = true,
            recoveryAction = "Ensure the file is downloaded locally and try selecting it again."
        ),
        DiagnosticErrorDefinition(
            code = FS_IMPORT_LIMIT_EXCEEDED,
            component = "filesleuth.import",
            stage = "IMPORT_LIMIT_CHECK",
            userMessage = "File exceeds the configured maximum file size limit.",
            technicalExplanation = "File size exceeded the active ResourceBudget cap before or during streaming import.",
            retryable = false,
            recoveryAction = "Increase the maximum file size in Settings (up to 100 MB) if appropriate."
        ),
        DiagnosticErrorDefinition(
            code = FS_QUARANTINE_WRITE_FAILED,
            component = "filesleuth.quarantine",
            stage = "QUARANTINE_COPY",
            userMessage = "Could not save a temporary copy in private storage.",
            technicalExplanation = "Quarantine directory creation or bounded file write failed.",
            retryable = true,
            recoveryAction = "Free up device storage or delete old temporary copies in Scan."
        ),
        DiagnosticErrorDefinition(
            code = FS_HASH_FAILED,
            component = "filesleuth.hash",
            stage = "HASH_SHA256",
            userMessage = "File fingerprint calculation failed.",
            technicalExplanation = "Cryptographic digest computation encountered an unexpected error.",
            retryable = true,
            recoveryAction = "Retry the file check or run a diagnostic self-test."
        ),
        DiagnosticErrorDefinition(
            code = FS_TYPE_DETECTION_FAILED,
            component = "filesleuth.detect",
            stage = "MAGIC_BYTE_IDENTIFICATION",
            userMessage = "Could not inspect the file header bytes.",
            technicalExplanation = "Magic-byte identification failed unexpectedly.",
            retryable = true,
            recoveryAction = "Retry the file check."
        ),
        DiagnosticErrorDefinition(
            code = FS_ANALYSIS_FAILED,
            component = "filesleuth.engine",
            stage = "FINDING_EVALUATION",
            userMessage = "Static file analysis could not complete.",
            technicalExplanation = "In-process restricted generic analyzer failed unexpectedly.",
            retryable = true,
            recoveryAction = "Retry the check and inspect Diagnostics if the error persists."
        ),
        DiagnosticErrorDefinition(
            code = FS_RESULT_PERSISTENCE_FAILED,
            component = "filesleuth.storage",
            stage = "ROOM_PERSISTENCE",
            userMessage = "File analysis finished but could not be saved.",
            technicalExplanation = "Room transaction saving file_samples, file_analyses, findings, and events failed.",
            retryable = true,
            recoveryAction = "Check free storage and run the file check again."
        ),
        DiagnosticErrorDefinition(
            code = FS_OPERATION_CANCELLED,
            component = "filesleuth.import",
            stage = "OPERATION_CANCELLED",
            userMessage = "File check was cancelled.",
            technicalExplanation = "User cancelled the operation before completion; temporary quarantine data was cleaned up.",
            retryable = true,
            recoveryAction = "Select the file again whenever you want to run the check."
        ),
        DiagnosticErrorDefinition(
            code = FS_ISOLATED_PARSER_UNAVAILABLE,
            component = "filesleuth.isolated_apk",
            stage = "ISOLATED_SERVICE_BIND",
            userMessage = "Isolated APK inspection service is unavailable on this runtime.",
            technicalExplanation = "Android refused or could not bind to IsolatedApkAnalysisService; SENTINEL never falls back to main-process deep APK parsing.",
            retryable = true,
            recoveryAction = "Retry deep inspection on a standard Android device runtime."
        ),
        DiagnosticErrorDefinition(
            code = FS_ISOLATED_PARSER_TIMEOUT,
            component = "filesleuth.isolated_apk",
            stage = "ISOLATED_SERVICE_EXEC",
            userMessage = "Isolated APK inspection timed out before completing.",
            technicalExplanation = "The isolated APK parser exceeded its wall-clock execution limit and was unbound.",
            retryable = true,
            recoveryAction = "Retry inspection or review generic file details."
        ),
        DiagnosticErrorDefinition(
            code = FS_ISOLATED_PARSER_CRASHED,
            component = "filesleuth.isolated_apk",
            stage = "ISOLATED_SERVICE_EXEC",
            userMessage = "Isolated APK inspection stopped unexpectedly.",
            technicalExplanation = "The isolated parser process disconnected or terminated while inspecting the package; main app process remained protected.",
            retryable = true,
            recoveryAction = "Treat the package cautiously; malformed archives can crash isolated parsers."
        ),
        DiagnosticErrorDefinition(
            code = DEVICE_PACKAGE_VISIBILITY_PARTIAL,
            component = "device.audit",
            stage = "PACKAGE_INVENTORY",
            userMessage = "Only launcher-visible apps can be reviewed on this Android version.",
            technicalExplanation = "Android 11+ package visibility restricts non-launcher packages without QUERY_ALL_PACKAGES.",
            retryable = false,
            recoveryAction = "This is an expected Android privacy boundary."
        ),
        DiagnosticErrorDefinition(
            code = DEVICE_CHECK_UNOBSERVABLE,
            component = "device.audit",
            stage = "POSTURE_INSPECTION",
            userMessage = "Some device settings cannot be read by ordinary apps.",
            technicalExplanation = "Android restricts non-privileged apps from reliably reading USB debugging, Developer Options, and encryption status.",
            retryable = false,
            recoveryAction = "Review those settings directly in Android System Settings."
        ),
        DiagnosticErrorDefinition(
            code = DEVICE_AUDIT_FAILED,
            component = "device.audit",
            stage = "DEVICE_AUDIT",
            userMessage = "Device security check could not complete.",
            technicalExplanation = "Package inspection or audit persistence encountered an unexpected failure.",
            retryable = true,
            recoveryAction = "Retry the device security check."
        ),
        DiagnosticErrorDefinition(
            code = URL_INVALID_INPUT,
            component = "phishlens.url",
            stage = "URL_NORMALIZATION",
            userMessage = "The entered text could not be inspected as a web link.",
            technicalExplanation = "Input was blank or malformed for URL parsing.",
            retryable = true,
            recoveryAction = "Paste a complete link starting with https:// or http://."
        ),
        DiagnosticErrorDefinition(
            code = URL_FETCH_BLOCKED_BY_POLICY,
            component = "phishlens.safefetch",
            stage = "SAFE_FETCH",
            userMessage = "Live destination check was blocked by network safety rules.",
            technicalExplanation = "SafeFetcher refused a private, loopback, link-local, metadata, or non-HTTP target.",
            retryable = false,
            recoveryAction = "Offline structural results remain available without contacting the address."
        ),
        DiagnosticErrorDefinition(
            code = URL_FETCH_TIMEOUT,
            component = "phishlens.safefetch",
            stage = "SAFE_FETCH",
            userMessage = "Live destination check timed out.",
            technicalExplanation = "Bounded SafeFetcher connection or read timeout expired.",
            retryable = true,
            recoveryAction = "Check your connection and retry if needed."
        ),
        DiagnosticErrorDefinition(
            code = URL_PROVIDER_RATE_LIMITED,
            component = "intel.provider",
            stage = "REPUTATION_LOOKUP",
            userMessage = "Reputation lookup was temporarily rate-limited.",
            technicalExplanation = "Provider returned a rate-limit response.",
            retryable = true,
            recoveryAction = "Wait briefly before retrying external lookups."
        ),
        DiagnosticErrorDefinition(
            code = URL_ANALYSIS_FAILED,
            component = "phishlens.url",
            stage = "URL_ANALYSIS",
            userMessage = "Link check could not complete.",
            technicalExplanation = "URL analysis or persistence encountered an error.",
            retryable = true,
            recoveryAction = "Retry checking the link."
        ),
        DiagnosticErrorDefinition(
            code = NETWATCH_PERMISSION_DENIED,
            component = "netwatch.vpn",
            stage = "VPN_PERMISSION",
            userMessage = "VPN permission was not granted.",
            technicalExplanation = "User declined or system restricted Android VpnService consent.",
            retryable = true,
            recoveryAction = "Approve the Android VPN consent dialog when live VPN is enabled on a validated device."
        ),
        DiagnosticErrorDefinition(
            code = NETWATCH_VPN_CONFLICT,
            component = "netwatch.vpn",
            stage = "CONNECTIVITY_CHECK",
            userMessage = "Another VPN is currently active on this phone.",
            technicalExplanation = "Android permits only one active VpnService at a time.",
            retryable = false,
            recoveryAction = "Offline DNS policy checks remain available without replacing your active VPN."
        ),
        DiagnosticErrorDefinition(
            code = NETWATCH_SERVICE_REVOKED,
            component = "netwatch.vpn",
            stage = "VPN_LIFECYCLE",
            userMessage = "Network monitoring was stopped by Android or another VPN.",
            technicalExplanation = "VpnService.onRevoke() ended the active monitoring session.",
            retryable = true,
            recoveryAction = "Review active VPN settings in Android System Settings."
        ),
        DiagnosticErrorDefinition(
            code = NETWATCH_DNS_UPSTREAM_FAILED,
            component = "netwatch.dns",
            stage = "DNS_FORWARDING",
            userMessage = "Upstream DNS lookup did not respond.",
            technicalExplanation = "Configured upstream DNS server timed out or returned a network error.",
            retryable = true,
            recoveryAction = "Verify network connectivity and Private DNS configuration."
        ),
        DiagnosticErrorDefinition(
            code = NETWATCH_OVERVIEW_FAILED,
            component = "netwatch.connectivity",
            stage = "CONNECTIVITY_INSPECTION",
            userMessage = "Could not inspect current network configuration.",
            technicalExplanation = "ConnectivityManager inspection or persistence failed.",
            retryable = true,
            recoveryAction = "Refresh network status from Network protection."
        ),
        DiagnosticErrorDefinition(
            code = SELF_TEST_CHECK_FAILED,
            component = "diagnostics.selftest",
            stage = "SELF_TEST",
            userMessage = "One or more internal diagnostic checks failed.",
            technicalExplanation = "A deterministic self-test vector or storage probe returned an unexpected result.",
            retryable = true,
            recoveryAction = "Expand the failed check below to review remediation steps."
        ),
        DiagnosticErrorDefinition(
            code = RETENTION_CLEANUP_FAILED,
            component = "diagnostics.retention",
            stage = "RETENTION_CLEANUP",
            userMessage = "Retention cleanup could not complete fully.",
            technicalExplanation = "One or more database pruning queries or file deletions failed.",
            retryable = true,
            recoveryAction = "Retry cleanup from Diagnostics & Logs."
        ),
        DiagnosticErrorDefinition(
            code = UNEXPECTED_ERROR,
            component = "sentinel.core",
            stage = "UNKNOWN",
            userMessage = "An unexpected error occurred.",
            technicalExplanation = "Unhandled non-fatal exception mapped to generic stable error code.",
            retryable = true,
            recoveryAction = "Retry the action and export diagnostics if the issue repeats."
        )
    ).associateBy { it.code }

    fun lookup(code: String?): DiagnosticErrorDefinition? = code?.let { entries[it] }

    fun lookupOrDefault(code: String?): DiagnosticErrorDefinition =
        lookup(code) ?: entries.getValue(UNEXPECTED_ERROR)
}
