package com.example.sentinel.core.common

import com.example.sentinel.engine.common.LimitHit

sealed class DomainError(val userMessage: String) {
    data class ImportSizeExceeded(
        val limitHit: LimitHit,
        val limitMiB: Int
    ) : DomainError("File exceeds the configured ${limitMiB} MiB import cap (${limitHit.observed} bytes read).")

    data class StorageUnavailable(val detail: String) : DomainError(detail)
    data class UnreadableSource(
        val detail: String,
        val isPermissionDenied: Boolean = false
    ) : DomainError(detail)
    data class Cancelled(val stage: String = "import") : DomainError("Operation cancelled during $stage.")
    data class NotFound(val detail: String) : DomainError(detail)
    data class Unexpected(val detail: String) : DomainError(detail)
}

sealed class Outcome<out T> {
    data class Success<T>(val value: T) : Outcome<T>()
    data class Failure(val error: DomainError) : Outcome<Nothing>()
}
