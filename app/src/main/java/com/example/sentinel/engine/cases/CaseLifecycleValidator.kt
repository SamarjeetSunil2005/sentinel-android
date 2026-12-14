package com.example.sentinel.engine.cases

import com.example.sentinel.engine.model.CaseStatus

/**
 * Enforces explicit case lifecycle transitions and input validation boundaries.
 */
object CaseLifecycleValidator {
    const val MAX_TITLE_LENGTH = 120
    const val MAX_SUMMARY_LENGTH = 1_000
    const val MAX_NOTE_LENGTH = 4_000

    sealed interface ValidationResult {
        data object Valid : ValidationResult
        data class Invalid(val reason: String) : ValidationResult
    }

    private val allowedTransitions: Map<CaseStatus, Set<CaseStatus>> = mapOf(
        CaseStatus.OPEN to setOf(CaseStatus.IN_PROGRESS, CaseStatus.CLOSED),
        CaseStatus.IN_PROGRESS to setOf(CaseStatus.OPEN, CaseStatus.CLOSED),
        CaseStatus.CLOSED to setOf(CaseStatus.OPEN, CaseStatus.IN_PROGRESS, CaseStatus.ARCHIVED),
        CaseStatus.ARCHIVED to setOf(CaseStatus.OPEN)
    )

    fun allowedNextStatuses(current: CaseStatus): Set<CaseStatus> =
        allowedTransitions[current].orEmpty()

    fun validateTransition(from: CaseStatus, to: CaseStatus): ValidationResult {
        if (from == to) {
            return ValidationResult.Invalid("Case is already ${from.displayLabel().lowercase()}.")
        }
        val allowed = allowedTransitions[from].orEmpty()
        return if (to in allowed) {
            ValidationResult.Valid
        } else {
            ValidationResult.Invalid(
                "Cannot change case status directly from ${from.displayLabel()} to ${to.displayLabel()}."
            )
        }
    }

    fun validateTitle(rawTitle: String): ValidationResult {
        val trimmed = rawTitle.trim()
        return when {
            trimmed.isEmpty() -> ValidationResult.Invalid("Please enter a case title.")
            trimmed.length > MAX_TITLE_LENGTH -> ValidationResult.Invalid(
                "Case title must be $MAX_TITLE_LENGTH characters or fewer."
            )
            else -> ValidationResult.Valid
        }
    }

    fun sanitizeSummary(rawSummary: String?): String? {
        val trimmed = rawSummary?.trim().orEmpty()
        if (trimmed.isEmpty()) return null
        return trimmed.take(MAX_SUMMARY_LENGTH)
    }

    fun validateNoteBody(rawBody: String): ValidationResult {
        val trimmed = rawBody.trim()
        return when {
            trimmed.isEmpty() -> ValidationResult.Invalid("Please enter a note before saving.")
            trimmed.length > MAX_NOTE_LENGTH -> ValidationResult.Invalid(
                "Note must be $MAX_NOTE_LENGTH characters or fewer."
            )
            else -> ValidationResult.Valid
        }
    }
}
