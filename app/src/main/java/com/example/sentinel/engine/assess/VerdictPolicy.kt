package com.example.sentinel.engine.assess

import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.Verdict

/**
 * Deterministic, explainable VerdictPolicy (D-023 + Audit Section 4 guardrails).
 *
 * Guardrails:
 * 1. NOT_FLAGGED never means "safe".
 * 2. POLICY_BLOCK evidence alone never elevates a verdict to SUSPICIOUS or MALICIOUS.
 * 3. High-entropy heuristic (FS-GEN-003) alone can never produce LIKELY_MALICIOUS or KNOWN_MALICIOUS.
 * 4. Pure OBSERVATION findings never elevate to SUSPICIOUS/MALICIOUS.
 */
object VerdictPolicy {

    fun evaluate(
        findings: List<FindingDraft>,
        analysisStatus: AnalysisStatus
    ): Verdict {
        // 1. KNOWN_MALICIOUS: exact confirmed indicator or consented high-confidence reputation match
        val hasKnownMalicious = findings.any { f ->
            (f.evidenceClass == EvidenceClass.CONFIRMED_INDICATOR ||
                f.evidenceClass == EvidenceClass.REPUTATION_MATCH) &&
                f.severity.rank >= Severity.HIGH.rank &&
                f.confidence == Confidence.HIGH
        }
        if (hasKnownMalicious) return Verdict.KNOWN_MALICIOUS

        // Filter out non-threat classes (OBSERVATION and POLICY_BLOCK) for threat escalation
        val actionable = findings.filter {
            it.evidenceClass != EvidenceClass.OBSERVATION &&
                it.evidenceClass != EvidenceClass.POLICY_BLOCK
        }

        // 2. LIKELY_MALICIOUS: >= 2 distinct categories with HIGH+ sev & MEDIUM+ conf,
        //    or >= 1 CRITICAL+HIGH non-entropy finding
        val highFindings = actionable.filter {
            it.severity.rank >= Severity.HIGH.rank &&
                it.confidence.rank >= Confidence.MEDIUM.rank &&
                it.code != "FS-GEN-003"
        }
        val distinctHighCategories = highFindings.map { it.category }.toSet()
        val hasCriticalHigh = actionable.any {
            it.severity == Severity.CRITICAL &&
                it.confidence == Confidence.HIGH &&
                it.code != "FS-GEN-003"
        }
        if (distinctHighCategories.size >= 2 || hasCriticalHigh) {
            return Verdict.LIKELY_MALICIOUS
        }

        // 3. SUSPICIOUS: >= 1 actionable MEDIUM+ sev & MEDIUM+ conf, or >= 3 actionable LOW+ findings
        val hasMediumHeuristic = actionable.any {
            it.severity.rank >= Severity.MEDIUM.rank &&
                it.confidence.rank >= Confidence.MEDIUM.rank
        }
        val lowOrHigherCount = actionable.count { it.severity.rank >= Severity.LOW.rank }
        if (hasMediumHeuristic || lowOrHigherCount >= 3) {
            return Verdict.SUSPICIOUS
        }

        // 4. UNDETERMINED: analysis incomplete, limit hit, or failed
        if (analysisStatus == AnalysisStatus.PARTIAL_LIMIT_HIT ||
            analysisStatus == AnalysisStatus.FAILED ||
            analysisStatus == AnalysisStatus.CANCELLED
        ) {
            return Verdict.UNDETERMINED
        }

        // 5. NOT_FLAGGED: nothing flagged by the checks that ran
        return Verdict.NOT_FLAGGED
    }
}
