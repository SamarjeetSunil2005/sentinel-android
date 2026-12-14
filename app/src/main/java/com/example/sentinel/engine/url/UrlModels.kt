package com.example.sentinel.engine.url

import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.Verdict

enum class UrlScanSource(val displayName: String) {
    MANUAL_INPUT("Entered manually"),
    CLIPBOARD_PASTE("Pasted by you"),
    SHARE_INTENT("Shared from another app"),
    QR_PAYLOAD("QR code payload"),
    FILE_IOC("Extracted from file")
}

data class RedirectHop(
    val url: String,
    val statusCode: Int? = null,
    val resolvedIp: String? = null,
    val blockedByPolicy: Boolean = false,
    val blockReason: String? = null
)

data class SafeFetchSummary(
    val attempted: Boolean = false,
    val completed: Boolean = false,
    val blockedByPolicy: Boolean = false,
    val blockReason: String? = null,
    val finalUrl: String? = null,
    val finalHost: String? = null,
    val resolvedIp: String? = null,
    val httpStatusCode: Int? = null,
    val contentType: String? = null,
    val pageTitle: String? = null,
    val redirectChain: List<RedirectHop> = emptyList(),
    val errorMessage: String? = null,
    val downgradedToHttp: Boolean = false
)

data class ReputationHit(
    val providerName: String,
    val indicatorValue: String,
    val reputation: String,
    val confidence: Int,
    val note: String
)

data class UrlAnalysisDraft(
    val rawInput: String,
    val normalizedUrl: String,
    val redactedUrl: String,
    val scheme: String,
    val host: String,
    val asciiHost: String,
    val displayHost: String,
    val port: Int?,
    val pathSummary: String,
    val queryParamNames: List<String>,
    val verdict: Verdict,
    val findings: List<FindingDraft>,
    val checksRun: List<String>,
    val checksNotRun: List<String>,
    val isIdn: Boolean,
    val isPunycode: Boolean,
    val hasHomographRisk: Boolean,
    val isShortener: Boolean,
    val isIpLiteral: Boolean,
    val hasEmbeddedCredentials: Boolean,
    val extractedDomain: String?,
    val extractedIp: String?
)

data class UrlScanRecord(
    val id: String,
    val scannedAtUtcMs: Long,
    val source: UrlScanSource,
    val rawUrlRedacted: String,
    val normalizedUrl: String,
    val scheme: String,
    val host: String,
    val asciiHost: String,
    val displayHost: String,
    val verdict: Verdict,
    val findings: List<Finding>,
    val checksRun: List<String>,
    val checksNotRun: List<String>,
    val safeFetchSummary: SafeFetchSummary?,
    val isIdn: Boolean,
    val isShortener: Boolean,
    val isIpLiteral: Boolean
)
