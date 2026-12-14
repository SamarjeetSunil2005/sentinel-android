package com.example.sentinel.engine.network

/**
 * Security-only DNS domain policy evaluator (Play VpnService policy compliant).
 *
 * Strictly evaluates user-defined security blocks and verified local malicious-domain
 * indicators. Contains ZERO ad-blocking or tracker-blocking lists.
 */
object DnsPolicyEngine {

    /**
     * Evaluates [rawDomain] against [userBlockedDomains] and [securityIndicatorDomains]
     * using exact-domain and parent-subdomain suffix matching.
     *
     * If [rawQueryPayload] is supplied (or generated for simulation) and the domain is blocked,
     * attaches an RFC 1035 synthetic NXDOMAIN response payload.
     */
    fun evaluateDomain(
        rawDomain: String,
        userBlockedDomains: Set<String>,
        securityIndicatorDomains: Set<String> = emptySet(),
        rawQueryPayload: ByteArray? = null
    ): DnsPolicyDecision? {
        val domain = DnsPacketParser.normalizeDomain(rawDomain) ?: return null
        val userNorm = userBlockedDomains.mapNotNull { DnsPacketParser.normalizeDomain(it) }.toSet()
        val secNorm = securityIndicatorDomains.mapNotNull { DnsPacketParser.normalizeDomain(it) }.toSet()

        val candidates = domainSuffixes(domain)

        val userMatch = candidates.firstOrNull { it in userNorm }
        if (userMatch != null) {
            val queryBytes = rawQueryPayload ?: DnsPacketParser.buildSimpleQueryPayload(domain)
            val synthetic = queryBytes?.let { DnsPacketParser.buildSyntheticNxdomainResponse(it) }
            return DnsPolicyDecision(
                normalizedDomain = domain,
                action = DnsPolicyAction.BLOCK_USER_LIST,
                matchedRule = userMatch,
                reason = "Matched '$userMatch' in your security blocklist. Synthetic NXDOMAIN would be returned when live DNS protection is active.",
                syntheticNxdomainBytes = synthetic
            )
        }

        val secMatch = candidates.firstOrNull { it in secNorm }
        if (secMatch != null) {
            val queryBytes = rawQueryPayload ?: DnsPacketParser.buildSimpleQueryPayload(domain)
            val synthetic = queryBytes?.let { DnsPacketParser.buildSyntheticNxdomainResponse(it) }
            return DnsPolicyDecision(
                normalizedDomain = domain,
                action = DnsPolicyAction.BLOCK_SECURITY_LIST,
                matchedRule = secMatch,
                reason = "Matched local malicious indicator '$secMatch'. Synthetic NXDOMAIN would be returned when live DNS protection is active.",
                syntheticNxdomainBytes = synthetic
            )
        }

        return DnsPolicyDecision(
            normalizedDomain = domain,
            action = DnsPolicyAction.ALLOW,
            matchedRule = null,
            reason = "No match on your local security blocklist. Allowing a domain does not prove it is safe.",
            syntheticNxdomainBytes = null
        )
    }

    /**
     * Returns exact domain and registrable parent suffixes, e.g.:
     * "a.b.evil.example" -> ["a.b.evil.example", "b.evil.example", "evil.example"]
     */
    internal fun domainSuffixes(normalizedDomain: String): List<String> {
        val parts = normalizedDomain.split('.')
        if (parts.size < 2) return listOf(normalizedDomain)
        val out = mutableListOf<String>()
        for (i in 0..(parts.size - 2)) {
            out.add(parts.subList(i, parts.size).joinToString("."))
        }
        return out
    }
}
