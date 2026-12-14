package com.example.sentinel.engine.assess

import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.Verdict
import org.junit.Assert.assertEquals
import org.junit.Test

class VerdictPolicyTest {

    @Test
    fun `policy block alone never escalates to suspicious or malicious (Audit Section 4)`() {
        val findings = listOf(
            FindingDraft(
                code = "PL-ACT-002",
                category = FindingCategory.NETWORK,
                evidenceClass = EvidenceClass.POLICY_BLOCK,
                title = "Blocked non-public IP",
                explanation = "SafeFetcher policy block",
                severity = Severity.HIGH,
                confidence = Confidence.HIGH
            )
        )
        assertEquals(Verdict.NOT_FLAGGED, VerdictPolicy.evaluate(findings, AnalysisStatus.COMPLETE))
    }

    @Test
    fun `high entropy alone can never produce LIKELY_MALICIOUS or KNOWN_MALICIOUS`() {
        val findings = listOf(
            FindingDraft(
                code = "FS-GEN-003",
                category = FindingCategory.OBFUSCATION,
                evidenceClass = EvidenceClass.HEURISTIC,
                title = "High entropy",
                explanation = "Weak contextual signal",
                severity = Severity.CRITICAL,
                confidence = Confidence.HIGH
            )
        )
        val verdict = VerdictPolicy.evaluate(findings, AnalysisStatus.COMPLETE)
        assertEquals(Verdict.SUSPICIOUS, verdict)
    }

    @Test
    fun `confirmed indicator produces KNOWN_MALICIOUS`() {
        val findings = listOf(
            FindingDraft(
                code = "FS-GEN-005",
                category = FindingCategory.INTEL,
                evidenceClass = EvidenceClass.CONFIRMED_INDICATOR,
                title = "Exact hash match",
                explanation = "Matched enabled malware list",
                severity = Severity.HIGH,
                confidence = Confidence.HIGH
            )
        )
        assertEquals(Verdict.KNOWN_MALICIOUS, VerdictPolicy.evaluate(findings, AnalysisStatus.COMPLETE))
    }

    @Test
    fun `two distinct high severity categories produce LIKELY_MALICIOUS`() {
        val findings = listOf(
            FindingDraft(
                code = "FS-APK-001",
                category = FindingCategory.IDENTITY,
                evidenceClass = EvidenceClass.HEURISTIC,
                title = "Signature anomaly",
                explanation = "Invalid signature",
                severity = Severity.HIGH,
                confidence = Confidence.HIGH
            ),
            FindingDraft(
                code = "FS-GEN-004",
                category = FindingCategory.STRUCTURE,
                evidenceClass = EvidenceClass.HEURISTIC,
                title = "Embedded executable",
                explanation = "Unexpected payload",
                severity = Severity.HIGH,
                confidence = Confidence.MEDIUM
            )
        )
        assertEquals(Verdict.LIKELY_MALICIOUS, VerdictPolicy.evaluate(findings, AnalysisStatus.COMPLETE))
    }

    @Test
    fun `partial limit hit without threat findings yields UNDETERMINED`() {
        assertEquals(
            Verdict.UNDETERMINED,
            VerdictPolicy.evaluate(emptyList(), AnalysisStatus.PARTIAL_LIMIT_HIT)
        )
    }
}
