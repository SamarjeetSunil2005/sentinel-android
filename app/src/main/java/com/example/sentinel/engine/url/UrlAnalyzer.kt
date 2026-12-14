package com.example.sentinel.engine.url

import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.Evidence
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.FindingCategory
import com.example.sentinel.engine.model.FindingDraft
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.model.Verdict
import java.net.IDN
import java.net.URI
import java.text.Normalizer

/**
 * Deterministic offline URL / phishing analyzer.
 *
 * Guarantees:
 * - Performs ZERO network access.
 * - Handles IDN, Punycode, mixed-script / Cyrillic / Greek homographs, embedded credentials,
 *   obfuscated IP literals, brand-impersonation subdomains, URL shorteners, open-redirect params,
 *   and optional local reputation matches.
 * - Redacts query parameter values before persistence.
 * - Never declares a link "safe" merely because no offline heuristic matched.
 */
object UrlAnalyzer {

    const val ENGINE_VERSION = "1.0.0-p4"
    const val MAX_URL_LENGTH = 2048

    private val ALLOWED_SCHEMES = setOf("http", "https")

    private val KNOWN_SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
        "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly", "goo.gl", "tiny.cc", "lnkd.in"
    )

    private val HIGH_VALUE_BRANDS = setOf(
        "google", "paypal", "apple", "microsoft", "amazon", "netflix",
        "facebook", "instagram", "whatsapp", "chase", "wellsfargo", "bankofamerica",
        "citibank", "dhl", "fedex", "usps", "icici", "hdfc", "sbi", "paytm", "phonepe"
    )

    private val SENSITIVE_PATH_KEYWORDS = setOf(
        "login", "signin", "sign-in", "verify", "verification", "account",
        "password", "reset", "bank", "wallet", "billing", "confirm", "unlock", "update-card"
    )

    private val REDIRECT_PARAM_NAMES = setOf(
        "redirect", "redirect_uri", "redirect_url", "next", "url", "target",
        "return", "return_url", "continue", "dest", "destination", "goto", "redir"
    )

    fun analyzeOffline(
        rawInput: String,
        reputationHits: List<ReputationHit> = emptyList(),
        safeFetchSummary: SafeFetchSummary? = null
    ): UrlAnalysisDraft {
        val trimmed = rawInput.trim()
        val findings = mutableListOf<FindingDraft>()
        val checksRun = mutableListOf(
            "URL syntax and scheme validation",
            "IDN, Punycode, and lookalike character check",
            "Host, subdomain, IP literal, and credential check",
            "Shortener and redirect parameter inspection",
            "Local saved indicator reputation check"
        )
        val checksNotRun = mutableListOf<String>()
        if (safeFetchSummary == null || !safeFetchSummary.attempted) {
            checksNotRun.add("Live remote destination & redirect inspection (opt-in only)")
        } else {
            checksRun.add("Opt-in SafeFetcher remote destination check")
        }
        checksNotRun.add("Third-party cloud threat-intelligence feeds (none configured by default)")

        if (trimmed.isEmpty()) {
            return emptyOrInvalidDraft(
                rawInput = rawInput,
                scheme = "",
                reason = "No link was entered.",
                findings = listOf(
                    urlFinding(
                        code = "PL-URL-001",
                        title = "Invalid or empty link",
                        explanation = "Enter a full web link starting with https:// or http:// to check it.",
                        severity = Severity.INFO,
                        confidence = Confidence.HIGH,
                        evidenceClass = EvidenceClass.HEURISTIC,
                        remediation = "Paste or type the full web address you want to inspect."
                    )
                ),
                checksRun = checksRun,
                checksNotRun = checksNotRun
            )
        }

        val cappedInput = if (trimmed.length > MAX_URL_LENGTH) {
            findings.add(
                urlFinding(
                    code = "PL-URL-009",
                    title = "Unusually long web link (${trimmed.length} characters)",
                    explanation = "Very long links are sometimes used to hide the real destination or carry obfuscated tracking/redirect data.",
                    severity = Severity.LOW,
                    confidence = Confidence.MEDIUM,
                    evidenceClass = EvidenceClass.HEURISTIC,
                    remediation = "Inspect the domain name carefully before opening unusually long links."
                )
            )
            trimmed.take(MAX_URL_LENGTH)
        } else {
            trimmed
        }

        // Normalize missing scheme only when input looks like a domain/URL without whitespace
        val hasExplicitScheme = cappedInput.contains("://") || Regex("^[A-Za-z][A-Za-z0-9+.-]*:").containsMatchIn(cappedInput)
        val candidateUrl = if (hasExplicitScheme) cappedInput else "https://$cappedInput"

        // Check scheme allowlist before URI parsing
        val rawScheme = candidateUrl.substringBefore(':').lowercase()
        if (rawScheme !in ALLOWED_SCHEMES) {
            findings.add(
                urlFinding(
                    code = "PL-URL-001",
                    title = "Non-web link scheme ($rawScheme:)",
                    explanation = "Only http:// and https:// web links can be safely inspected as web destinations. Schemes like javascript:, data:, file:, or intent: can trigger unexpected behavior if executed.",
                    severity = Severity.HIGH,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Do not open links using unfamiliar or non-web schemes from untrusted messages.",
                    evidence = listOf("scheme" to rawScheme)
                )
            )
            return emptyOrInvalidDraft(
                rawInput = rawInput,
                scheme = rawScheme,
                reason = "Non-web scheme",
                findings = findings,
                checksRun = checksRun,
                checksNotRun = checksNotRun,
                verdict = Verdict.SUSPICIOUS
            )
        }

        if (!candidateUrl.startsWith("$rawScheme://", ignoreCase = true)) {
            findings.add(
                urlFinding(
                    code = "PL-URL-001",
                    title = "Malformed web address",
                    explanation = "Web links must use 'https://' or 'http://' followed by a valid domain or IP address.",
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Check that the link starts with https:// or http://."
                )
            )
            return emptyOrInvalidDraft(
                rawInput = rawInput,
                scheme = rawScheme,
                reason = "Malformed scheme separator",
                findings = findings,
                checksRun = checksRun,
                checksNotRun = checksNotRun
            )
        }

        // Parse authority manually + URI to catch userinfo & raw unicode hosts safely
        val afterScheme = candidateUrl.substringAfter("://")
        val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        val hasEmbeddedCredentials = authority.contains('@')
        val hostAndPort = authority.substringAfterLast('@')
        val rawHostUnnormalized = if (hostAndPort.startsWith("[")) {
            hostAndPort.substringAfter('[').substringBefore(']')
        } else {
            hostAndPort.substringBefore(':')
        }.trim()
        val hasFullwidthDots = rawHostUnnormalized.any { it == '\u3002' || it == '\uFF0E' || it == '\uFF61' }
        val rawHost = Normalizer.normalize(rawHostUnnormalized, Normalizer.Form.NFC)
            .replace('\u3002', '.')
            .replace('\uFF0E', '.')
            .replace('\uFF61', '.')
            .trimEnd('.')

        val portStr = if (hostAndPort.startsWith("[")) {
            hostAndPort.substringAfter(']', "").removePrefix(":").takeIf { it.isNotEmpty() }
        } else if (hostAndPort.contains(':')) {
            hostAndPort.substringAfter(':').takeIf { it.isNotEmpty() }
        } else {
            null
        }
        val port = portStr?.toIntOrNull()
        val hasInvalidPort = portStr != null && (port == null || port !in 1..65535)

        if (rawHost.isBlank() || rawHost.any { it.isWhitespace() || it.code < 0x20 } || hasInvalidPort) {
            findings.add(
                urlFinding(
                    code = "PL-URL-001",
                    title = if (hasInvalidPort) "Invalid network port in web address" else "Malformed web address",
                    explanation = if (hasInvalidPort) {
                        "The port number in this web address is outside the valid 1–65535 range."
                    } else {
                        "This text does not contain a valid web domain or address."
                    },
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Check that you copied the full web link without extra spaces or invalid port numbers."
                )
            )
            return emptyOrInvalidDraft(
                rawInput = rawInput,
                scheme = rawScheme,
                reason = if (hasInvalidPort) "Invalid port" else "Malformed host",
                findings = findings,
                checksRun = checksRun,
                checksNotRun = checksNotRun
            )
        }

        // 1. Embedded credentials check (user:pass@real-host) — redact userinfo in evidence
        if (hasEmbeddedCredentials) {
            val userInfo = authority.substringBeforeLast('@')
            findings.add(
                urlFinding(
                    code = "PL-URL-002",
                    title = "Hidden destination using '@' sign",
                    explanation = "This link includes text before an '@' sign, which browsers treat as a login prefix rather than the real website. Attackers often use this trick to make a link look like a trusted site while sending you to '$rawHost'.",
                    severity = Severity.HIGH,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Do not open this link. The actual destination server is '$rawHost'.",
                    evidence = listOf(
                        "userinfo_present" to "redacted (${userInfo.length} chars)",
                        "has_password_separator" to userInfo.contains(':').toString(),
                        "actual_host" to rawHost
                    )
                )
            )
        }

        // 2. IDN / Punycode / Homograph detection
        val asciiHost = try {
            IDN.toASCII(rawHost, IDN.ALLOW_UNASSIGNED).lowercase()
        } catch (_: IllegalArgumentException) {
            rawHost.lowercase()
        }
        val displayHost = try {
            IDN.toUnicode(asciiHost, IDN.ALLOW_UNASSIGNED).lowercase()
        } catch (_: IllegalArgumentException) {
            rawHost.lowercase()
        }
        val isPunycode = asciiHost.split('.').any { it.startsWith("xn--") }
        val isIdn = isPunycode || hasFullwidthDots || rawHost.any { it.code > 127 }
        val homographInfo = detectHomographRisk(displayHost, isIdn)

        if (homographInfo != null) {
            findings.add(
                urlFinding(
                    code = "PL-URL-003",
                    title = "Lookalike international characters detected",
                    explanation = "This web address uses ${homographInfo.reason} that can mimic familiar Latin letters. Its real technical domain is '$asciiHost'.",
                    severity = Severity.HIGH,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.HEURISTIC,
                    remediation = "Verify the website manually by typing the official address into your browser instead of tapping this link.",
                    evidence = listOf(
                        "display_host" to displayHost,
                        "punycode_host" to asciiHost
                    )
                )
            )
        } else if (isPunycode) {
            findings.add(
                urlFinding(
                    code = "PL-URL-003B",
                    title = "Internationalized domain name (Punycode)",
                    explanation = "This link uses an international domain encoded as '$asciiHost' (displays as '$displayHost'). Many legitimate international sites use Punycode, but inspect the spelling carefully.",
                    severity = Severity.LOW,
                    confidence = Confidence.MEDIUM,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Confirm that you expected an internationalized domain name.",
                    evidence = listOf(
                        "display_host" to displayHost,
                        "punycode_host" to asciiHost
                    )
                )
            )
        }

        // 3. IP literal check (including obfuscated integer / hex / octal / IPv6)
        val ipDecision = IpAddressPolicy.parseHostIpLiteral(rawHost)
        val isIpLiteral = ipDecision != null
        if (ipDecision != null) {
            val isObfuscated = rawHost != ipDecision.normalizedIp && !rawHost.contains(':')
            val severity = if (!ipDecision.allowed || isObfuscated) Severity.HIGH else Severity.MEDIUM
            val detail = when {
                !ipDecision.allowed -> "It points directly to a local or private network address (${ipDecision.normalizedIp}: ${ipDecision.blockReason})."
                isObfuscated -> "It uses an obfuscated numeric IP format that decodes to ${ipDecision.normalizedIp}."
                else -> "Legitimate consumer websites almost always use a readable domain name rather than a raw IP address (${ipDecision.normalizedIp})."
            }
            findings.add(
                urlFinding(
                    code = "PL-URL-004",
                    title = if (isObfuscated) "Obfuscated IP address link" else "Direct IP address instead of domain name",
                    explanation = detail,
                    severity = severity,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Avoid signing in or entering personal details on a raw IP address link unless you manage that server yourself.",
                    evidence = listOf(
                        "raw_host" to rawHost,
                        "normalized_ip" to ipDecision.normalizedIp
                    )
                )
            )
        }

        // 4. URL shortener check
        val isShortener = asciiHost in KNOWN_SHORTENERS || KNOWN_SHORTENERS.any { asciiHost.endsWith(".$it") }
        if (isShortener) {
            findings.add(
                urlFinding(
                    code = "PL-URL-006",
                    title = "Shortened link hides the real destination",
                    explanation = "'$asciiHost' is a link shortener. You cannot tell which website it redirects to from the link alone.",
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Use the optional 'Inspect live destination' check or verify the sender before opening.",
                    evidence = listOf("shortener_host" to asciiHost)
                )
            )
        }

        // 5. Subdomain depth, DNS label bounds & brand impersonation heuristic
        val labels = asciiHost.split('.').filter { it.isNotEmpty() }
        if (!isIpLiteral && (asciiHost.length > 253 || labels.any { it.length > 63 })) {
            findings.add(
                urlFinding(
                    code = "PL-URL-001",
                    title = "Oversized domain name label",
                    explanation = "Standard DNS domain labels are at most 63 characters and full hostnames at most 253 characters.",
                    severity = Severity.LOW,
                    confidence = Confidence.HIGH,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Verify that the web address was not corrupted or obfuscated."
                )
            )
        }
        if (!isIpLiteral && labels.size >= 3) {
            val registrableBase = labels.takeLast(2).joinToString(".")
            val subdomainPart = labels.dropLast(2).joinToString(".")
            val impersonatedBrand = HIGH_VALUE_BRANDS.firstOrNull { brand ->
                subdomainPart.contains(brand) && !registrableBase.startsWith("$brand.")
            }
            if (impersonatedBrand != null) {
                findings.add(
                    urlFinding(
                        code = "PL-URL-005",
                        title = "Possible brand lookalike in subdomain",
                        explanation = "This link mentions '$impersonatedBrand' in its subdomain ('$subdomainPart'), but the actual registered domain is '$registrableBase'. Phishing links frequently put trusted brand names before an unrelated domain.",
                        severity = Severity.MEDIUM,
                        confidence = Confidence.MEDIUM,
                        evidenceClass = EvidenceClass.HEURISTIC,
                        remediation = "Check whether '$registrableBase' is genuinely owned by the service you expect.",
                        evidence = listOf(
                            "subdomain" to subdomainPart,
                            "base_domain" to registrableBase
                        )
                    )
                )
            }
            if (labels.size >= 5) {
                findings.add(
                    urlFinding(
                        code = "PL-URL-007",
                        title = "Deeply nested subdomains (${labels.size} levels)",
                        explanation = "Links with many nested subdomain levels can obscure the real website name on mobile screens.",
                        severity = Severity.LOW,
                        confidence = Confidence.LOW,
                        evidenceClass = EvidenceClass.HEURISTIC,
                        remediation = "Focus on the last two domain segments ('$registrableBase').",
                        evidence = listOf("host" to asciiHost)
                    )
                )
            }
        }

        // 6. Path, query, unencrypted HTTP, port, open-redirect checks
        val pathAndRest = afterScheme.substringAfter('/', missingDelimiterValue = "")
        val rawPath = "/" + pathAndRest.substringBefore('?').substringBefore('#')
        val rawQuery = pathAndRest.substringAfter('?', missingDelimiterValue = "").substringBefore('#')
        val queryPairs = if (rawQuery.isBlank()) emptyList() else rawQuery.split('&').filter { it.isNotBlank() }
        val queryParamNames = queryPairs.map { it.substringBefore('=').lowercase() }.distinct()

        if (port != null && port !in setOf(80, 443)) {
            findings.add(
                urlFinding(
                    code = "PL-URL-008",
                    title = "Unusual network port ($port)",
                    explanation = "Standard websites use port 443 (HTTPS) or 80 (HTTP). Port $port is uncommon for everyday web pages.",
                    severity = Severity.LOW,
                    confidence = Confidence.MEDIUM,
                    evidenceClass = EvidenceClass.OBSERVATION,
                    remediation = "Confirm why this link specifies a non-standard port before opening it.",
                    evidence = listOf("port" to port.toString())
                )
            )
        }

        val pathLower = rawPath.lowercase()
        if (rawScheme == "http" && SENSITIVE_PATH_KEYWORDS.any { pathLower.contains(it) }) {
            findings.add(
                urlFinding(
                    code = "PL-URL-010",
                    title = "Unencrypted HTTP link for a sensitive page",
                    explanation = "This link uses unencrypted http:// while referencing account or login terms in its path. Legitimate sign-in pages should always use https://.",
                    severity = Severity.MEDIUM,
                    confidence = Confidence.MEDIUM,
                    evidenceClass = EvidenceClass.HEURISTIC,
                    remediation = "Never enter passwords or payment information on an http:// page.",
                    evidence = listOf("scheme" to rawScheme, "path" to rawPath.take(120))
                )
            )
        }

        // Open-redirect parameter check (plain, protocol-relative, single-encoded, and double-encoded)
        val suspiciousRedirectParam = queryPairs.firstOrNull { pair ->
            val key = pair.substringBefore('=').lowercase()
            val value = pair.substringAfter('=', "").lowercase()
            key in REDIRECT_PARAM_NAMES && (
                value.startsWith("http://") ||
                    value.startsWith("https://") ||
                    value.startsWith("//") ||
                    value.startsWith("http%3a") ||
                    value.startsWith("https%3a") ||
                    value.startsWith("%2f%2f") ||
                    value.startsWith("http%253a") ||
                    value.startsWith("https%253a") ||
                    value.startsWith("%252f%252f")
                )
        }
        if (suspiciousRedirectParam != null) {
            val paramKey = suspiciousRedirectParam.substringBefore('=')
            findings.add(
                urlFinding(
                    code = "PL-URL-011",
                    title = "Link embeds another redirect address",
                    explanation = "The query parameter '$paramKey' contains another web address. Attackers sometimes abuse redirects on trusted sites to forward visitors to phishing pages.",
                    severity = Severity.LOW,
                    confidence = Confidence.MEDIUM,
                    evidenceClass = EvidenceClass.HEURISTIC,
                    remediation = "Check where the link ultimately leads before signing in.",
                    evidence = listOf("parameter" to paramKey)
                )
            )
        }

        // 7. Local reputation hits (user blocklist or verified local security list)
        reputationHits.forEach { hit ->
            val sev = if (hit.reputation.equals("MALICIOUS", ignoreCase = true)) Severity.CRITICAL else Severity.MEDIUM
            findings.add(
                urlFinding(
                    code = "PL-REP-001",
                    title = "Matched local security blocklist (${hit.providerName})",
                    explanation = hit.note,
                    severity = sev,
                    confidence = if (hit.confidence >= 80) Confidence.HIGH else Confidence.MEDIUM,
                    evidenceClass = EvidenceClass.REPUTATION_MATCH,
                    remediation = "Do not open this link or enter any personal credentials.",
                    evidence = listOf(
                        "provider" to hit.providerName,
                        "matched_indicator" to hit.indicatorValue,
                        "reputation" to hit.reputation
                    )
                )
            )
        }

        // 8. Opt-in SafeFetcher policy block or cross-domain redirect note
        if (safeFetchSummary != null && safeFetchSummary.attempted) {
            if (safeFetchSummary.blockedByPolicy) {
                findings.add(
                    urlFinding(
                        code = "PL-ACT-002",
                        title = "Live inspection blocked by network safety policy",
                        explanation = safeFetchSummary.blockReason
                            ?: "SafeFetcher blocked this request because it resolved to a local, private, or restricted network range.",
                        severity = Severity.INFO,
                        confidence = Confidence.HIGH,
                        evidenceClass = EvidenceClass.POLICY_BLOCK,
                        remediation = "Sentinel blocks live probes to local/private networks to protect devices on your Wi-Fi or corporate network.",
                        evidence = listOfNotNull(
                            safeFetchSummary.resolvedIp?.let { "resolved_ip" to it },
                            safeFetchSummary.blockReason?.let { "policy_reason" to it }
                        )
                    )
                )
            } else if (safeFetchSummary.completed && !safeFetchSummary.finalHost.isNullOrBlank() &&
                !safeFetchSummary.finalHost.equals(asciiHost, ignoreCase = true)
            ) {
                findings.add(
                    urlFinding(
                        code = "PL-ACT-001",
                        title = "Link redirects to a different website (${safeFetchSummary.finalHost})",
                        explanation = "Following redirects safely revealed that this link leads from '$asciiHost' to '${safeFetchSummary.finalHost}'.",
                        severity = if (isShortener) Severity.INFO else Severity.LOW,
                        confidence = Confidence.HIGH,
                        evidenceClass = EvidenceClass.OBSERVATION,
                        remediation = "Check whether you trust '${safeFetchSummary.finalHost}' before opening the link.",
                        evidence = listOf(
                            "initial_host" to asciiHost,
                            "final_host" to safeFetchSummary.finalHost
                        )
                    )
                )
            }
            if (safeFetchSummary.downgradedToHttp) {
                findings.add(
                    urlFinding(
                        code = "PL-ACT-003",
                        title = "Link downgraded from HTTPS to unencrypted HTTP",
                        explanation = "The link began over encrypted https:// but redirected to an unencrypted http:// address.",
                        severity = Severity.MEDIUM,
                        confidence = Confidence.HIGH,
                        evidenceClass = EvidenceClass.OBSERVATION,
                        remediation = "Avoid entering passwords or sensitive details after an HTTPS-to-HTTP downgrade.",
                        evidence = listOfNotNull(
                            "initial_scheme" to rawScheme,
                            safeFetchSummary.finalHost?.let { "final_host" to it }
                        )
                    )
                )
            }
        }

        val normalizedUrl = buildNormalizedUrl(rawScheme, asciiHost, port, rawPath, rawQuery)
        val redactedUrl = buildRedactedUrl(rawScheme, asciiHost, port, rawPath, queryParamNames)
        val verdict = computeVerdict(findings)

        return UrlAnalysisDraft(
            rawInput = rawInput,
            normalizedUrl = normalizedUrl,
            redactedUrl = redactedUrl,
            scheme = rawScheme,
            host = rawHost.lowercase(),
            asciiHost = asciiHost,
            displayHost = displayHost,
            port = port,
            pathSummary = rawPath.take(160),
            queryParamNames = queryParamNames,
            verdict = verdict,
            findings = findings,
            checksRun = checksRun,
            checksNotRun = checksNotRun,
            isIdn = isIdn,
            isPunycode = isPunycode,
            hasHomographRisk = homographInfo != null,
            isShortener = isShortener,
            isIpLiteral = isIpLiteral,
            hasEmbeddedCredentials = hasEmbeddedCredentials,
            extractedDomain = if (!isIpLiteral && asciiHost.contains('.')) asciiHost else null,
            extractedIp = ipDecision?.normalizedIp
        )
    }

    private data class HomographFinding(val reason: String)

    private fun detectHomographRisk(displayHost: String, isIdn: Boolean): HomographFinding? {
        if (!isIdn) return null
        var hasLatin = false
        var hasCyrillic = false
        var hasGreek = false
        var hasOtherNonAscii = false

        for (ch in displayHost) {
            when {
                ch in 'a'..'z' || ch in 'A'..'Z' -> hasLatin = true
                Character.UnicodeBlock.of(ch) == Character.UnicodeBlock.CYRILLIC -> hasCyrillic = true
                Character.UnicodeBlock.of(ch) == Character.UnicodeBlock.GREEK -> hasGreek = true
                ch.code > 127 && ch.isLetter() -> hasOtherNonAscii = true
            }
        }

        return when {
            hasLatin && (hasCyrillic || hasGreek) ->
                HomographFinding("mixed Latin and Cyrillic/Greek scripts")
            hasCyrillic && displayHost.split('.').any { label ->
                label.isNotEmpty() && label.all { it in CYRILLIC_LATIN_LOOKALIKES || it in '0'..'9' || it == '-' }
            } ->
                HomographFinding("Cyrillic characters that visually match Latin letters")
            hasGreek && hasLatin ->
                HomographFinding("mixed Greek and Latin characters")
            hasOtherNonAscii && hasLatin && displayHost.any { it in CONFUSABLE_MISC } ->
                HomographFinding("confusable Unicode lookalike characters")
            else -> null
        }
    }

    private val CYRILLIC_LATIN_LOOKALIKES = setOf(
        '\u0430', '\u0435', '\u043E', '\u0440', '\u0441', '\u0443', '\u0445',
        '\u0456', '\u0458', '\u0455', '\u04BB', '\u0410', '\u0412', '\u0415',
        '\u041A', '\u041C', '\u041D', '\u041E', '\u0420', '\u0421', '\u0422', '\u0425'
    )

    private val CONFUSABLE_MISC = setOf('\u0131', '\u0261', '\u0251', '\u2010', '\u2212')

    private fun computeVerdict(findings: List<FindingDraft>): Verdict {
        val hasKnownMaliciousRep = findings.any {
            it.evidenceClass == EvidenceClass.REPUTATION_MATCH &&
                (it.severity == Severity.CRITICAL || it.severity == Severity.HIGH)
        }
        if (hasKnownMaliciousRep) return Verdict.KNOWN_MALICIOUS

        val highCount = findings.count {
            it.severity == Severity.HIGH && it.evidenceClass != EvidenceClass.POLICY_BLOCK
        }
        val mediumCount = findings.count {
            it.severity == Severity.MEDIUM && it.evidenceClass != EvidenceClass.POLICY_BLOCK
        }
        return when {
            highCount >= 2 -> Verdict.LIKELY_MALICIOUS
            highCount >= 1 || mediumCount >= 1 -> Verdict.SUSPICIOUS
            else -> Verdict.NOT_FLAGGED
        }
    }

    private fun buildNormalizedUrl(
        scheme: String,
        asciiHost: String,
        port: Int?,
        path: String,
        query: String
    ): String {
        val hostFormatted = if (asciiHost.contains(':') && !asciiHost.startsWith("[")) "[$asciiHost]" else asciiHost
        val portPart = when {
            port == null -> ""
            scheme == "https" && port == 443 -> ""
            scheme == "http" && port == 80 -> ""
            else -> ":$port"
        }
        val queryPart = if (query.isBlank()) "" else "?$query"
        return try {
            URI(scheme, null, hostFormatted.removePrefix("[").removeSuffix("]"), port ?: -1, path, query.ifBlank { null }, null).toASCIIString()
        } catch (_: Exception) {
            "$scheme://$hostFormatted$portPart$path$queryPart"
        }
    }

    private fun buildRedactedUrl(
        scheme: String,
        asciiHost: String,
        port: Int?,
        path: String,
        queryParamNames: List<String>
    ): String {
        val hostFormatted = if (asciiHost.contains(':') && !asciiHost.startsWith("[")) "[$asciiHost]" else asciiHost
        val portPart = when {
            port == null -> ""
            scheme == "https" && port == 443 -> ""
            scheme == "http" && port == 80 -> ""
            else -> ":$port"
        }
        val redactedQuery = if (queryParamNames.isEmpty()) {
            ""
        } else {
            "?" + queryParamNames.joinToString("&") { "$it=<redacted>" }
        }
        return "$scheme://$hostFormatted$portPart$path$redactedQuery"
    }

    private fun emptyOrInvalidDraft(
        rawInput: String,
        scheme: String,
        reason: String,
        findings: List<FindingDraft>,
        checksRun: List<String>,
        checksNotRun: List<String>,
        verdict: Verdict = Verdict.UNDETERMINED
    ): UrlAnalysisDraft {
        val safeSnippet = DiagnosticRedactor.sanitizeText(rawInput.trim().take(256))
        return UrlAnalysisDraft(
            rawInput = rawInput,
            normalizedUrl = safeSnippet,
            redactedUrl = safeSnippet,
            scheme = scheme,
            host = "",
            asciiHost = "",
            displayHost = reason,
        port = null,
        pathSummary = "",
        queryParamNames = emptyList(),
        verdict = verdict,
        findings = findings,
        checksRun = checksRun,
        checksNotRun = checksNotRun,
        isIdn = false,
        isPunycode = false,
        hasHomographRisk = false,
        isShortener = false,
        isIpLiteral = false,
        hasEmbeddedCredentials = false,
            extractedDomain = null,
            extractedIp = null
        )
    }

    private fun urlFinding(
        code: String,
        title: String,
        explanation: String,
        severity: Severity,
        confidence: Confidence,
        evidenceClass: EvidenceClass,
        remediation: String,
        evidence: List<Pair<String, String?>> = emptyList()
    ): FindingDraft = FindingDraft(
        code = code,
        category = when {
            evidenceClass == EvidenceClass.REPUTATION_MATCH -> FindingCategory.INTEL
            evidenceClass == EvidenceClass.POLICY_BLOCK -> FindingCategory.NETWORK
            else -> FindingCategory.IDENTITY
        },
        evidenceClass = evidenceClass,
        title = title,
        explanation = explanation,
        severity = severity,
        confidence = confidence,
        params = mapOf("remediation" to remediation),
        evidence = evidence.map { (label, value) ->
            Evidence(evidenceClass = evidenceClass, label = label, value = value)
        },
        ruleId = code
    )
}
