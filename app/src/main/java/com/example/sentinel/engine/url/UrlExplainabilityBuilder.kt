package com.example.sentinel.engine.url

import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.Verdict

enum class SignalProvenance(val badgeLabel: String) {
    LOCAL_CHECK("Local check"),
    LOCAL_INTEL("Local blocklist"),
    SAFE_FETCH("Opt-in live check")
}

data class UrlExplanationReason(
    val headline: String,
    val plainExplanation: String,
    val provenance: SignalProvenance,
    val severity: Severity,
    val findingCode: String,
    val isPolicyBlock: Boolean
)

data class UrlExplainabilitySummary(
    val title: String,
    val summaryStatement: String,
    val reasons: List<UrlExplanationReason>,
    val policyBlockNotice: String?,
    val checksNotPerformed: List<String>,
    val hasZeroSecurityFindings: Boolean
)

/**
 * Pure-Kotlin explainability builder for PhishLens link results (V5).
 *
 * Guarantees:
 * - Maps strictly to actual persisted [Finding] items and check provenance (zero fabricated reasons).
 * - Never invents a numeric trust score or declares a link "safe".
 * - Clearly distinguishes SafeFetcher network policy blocks from malicious link verdicts.
 * - Explicitly surfaces checks that were not performed.
 */
object UrlExplainabilityBuilder {

    const val MAX_PRIMARY_REASONS = 3

    fun build(scan: UrlScanRecord): UrlExplainabilitySummary {
        val policyBlockFindings = scan.findings.filter { it.evidenceClass == EvidenceClass.POLICY_BLOCK }
        val securityFindings = scan.findings.filter { it.evidenceClass != EvidenceClass.POLICY_BLOCK }

        val rankedReasons = securityFindings
            .sortedWith(
                compareByDescending<Finding> { it.severity.rank }
                    .thenByDescending { it.confidence.rank }
                    .thenBy { it.code }
            )
            .take(MAX_PRIMARY_REASONS)
            .map { finding ->
                UrlExplanationReason(
                    headline = plainHeadlineFor(finding),
                    plainExplanation = finding.explanation,
                    provenance = resolveProvenance(finding),
                    severity = finding.severity,
                    findingCode = finding.code,
                    isPolicyBlock = false
                )
            }

        val policyBlockNotice = when {
            policyBlockFindings.isNotEmpty() -> {
                val reason = scan.safeFetchSummary?.blockReason
                    ?: policyBlockFindings.first().explanation
                "Live destination inspection was stopped by Sentinel's network safety policy ($reason). A safety policy block prevents probes to private or restricted networks and is not a malicious-site verdict."
            }
            scan.safeFetchSummary?.blockedByPolicy == true -> {
                val reason = scan.safeFetchSummary.blockReason
                    ?: "restricted or private network address"
                "Live destination inspection was stopped by Sentinel's network safety policy ($reason). This is a local safety restriction, not a malicious-site verdict."
            }
            else -> null
        }

        val hasZeroSecurityFindings = rankedReasons.isEmpty()

        val summaryStatement = when {
            scan.verdict == Verdict.KNOWN_MALICIOUS ->
                "This link matched an active entry in your local security blocklist."
            scan.verdict == Verdict.LIKELY_MALICIOUS ->
                "Multiple high-severity phishing traits were observed during analysis."
            scan.verdict == Verdict.SUSPICIOUS ->
                "One or more suspicious traits stood out in this link."
            scan.verdict == Verdict.UNDETERMINED ->
                "The link could not be parsed as a standard web address, so only basic validation ran."
            hasZeroSecurityFindings && policyBlockNotice != null ->
                "No phishing indicators were matched offline, and live inspection was stopped by local network safety policy. This does not prove the destination is safe."
            hasZeroSecurityFindings ->
                "No phishing traits were spotted by the checks Sentinel ran. Zero findings does not guarantee a website is safe."
            else ->
                "Only informational observations were noted. Review them below; zero high-risk findings does not prove a website is safe."
        }

        return UrlExplainabilitySummary(
            title = "Why this link got this result",
            summaryStatement = summaryStatement,
            reasons = rankedReasons,
            policyBlockNotice = policyBlockNotice,
            checksNotPerformed = scan.checksNotRun.distinct(),
            hasZeroSecurityFindings = hasZeroSecurityFindings
        )
    }

    internal fun resolveProvenance(finding: Finding): SignalProvenance {
        return when {
            finding.evidenceClass == EvidenceClass.REPUTATION_MATCH ||
                finding.code.startsWith("PL-REP-") -> SignalProvenance.LOCAL_INTEL
            finding.evidenceClass == EvidenceClass.POLICY_BLOCK ||
                finding.code.startsWith("PL-ACT-") -> SignalProvenance.SAFE_FETCH
            else -> SignalProvenance.LOCAL_CHECK
        }
    }

    private fun plainHeadlineFor(finding: Finding): String {
        return when (finding.code) {
            "PL-REP-001" -> "Matched your local security blocklist"
            "PL-URL-002" -> "Uses an '@' prefix that hides the real server"
            "PL-URL-003" -> "Uses lookalike international characters"
            "PL-URL-003B" -> "Uses an internationalized (Punycode) domain"
            "PL-URL-004" -> "Points directly to a raw IP address"
            "PL-URL-005" -> "Includes a known brand name inside a different domain"
            "PL-URL-006" -> "Uses a link shortener that hides the final destination"
            "PL-URL-007" -> "Uses many nested subdomains"
            "PL-URL-008" -> "Uses an uncommon network port"
            "PL-URL-009" -> "Unusually long link address"
            "PL-URL-010" -> "Uses unencrypted HTTP on a sensitive path"
            "PL-URL-011" -> "Embeds a second redirect address in its parameters"
            "PL-ACT-001" -> "Redirects to a different domain"
            "PL-ACT-003" -> "Downgrades from encrypted HTTPS to HTTP"
            else -> finding.title
        }
    }
}
