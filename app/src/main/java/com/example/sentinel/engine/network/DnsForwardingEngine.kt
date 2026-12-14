package com.example.sentinel.engine.network

import com.example.sentinel.engine.common.SentinelClock
import kotlinx.coroutines.sync.Semaphore

/**
 * Pure-Kotlin DNS forwarding, policy enforcement, bounded LRU TTL cache, loop-prevention,
 * and concurrency-limiting engine for NetWatch live DNS monitoring.
 */
interface DnsUpstreamTransport {
    suspend fun forward(upstreamIp: String, queryBytes: ByteArray, timeoutMs: Long): ByteArray?
}

data class DnsBlocklistSnapshot(
    val userBlockedDomains: Set<String> = emptySet(),
    val securityIndicatorDomains: Set<String> = emptySet()
)

sealed class DnsForwardOutcome {
    data class Blocked(
        val domain: String,
        val qtype: Int,
        val decision: DnsPolicyDecision,
        val responsePayload: ByteArray,
        val isSynthetic: Boolean = true
    ) : DnsForwardOutcome()

    data class CachedAllowed(
        val domain: String,
        val qtype: Int,
        val responsePayload: ByteArray
    ) : DnsForwardOutcome()

    data class ForwardedAllowed(
        val domain: String,
        val qtype: Int,
        val upstreamIp: String,
        val responsePayload: ByteArray,
        val latencyMs: Long
    ) : DnsForwardOutcome()

    data class UpstreamFailed(
        val domain: String,
        val qtype: Int,
        val reason: String,
        val fallbackResponsePayload: ByteArray?
    ) : DnsForwardOutcome()

    data class Dropped(val reason: String) : DnsForwardOutcome()
}

class DnsForwardingEngine(
    private val upstreamTransport: DnsUpstreamTransport,
    private val clock: SentinelClock,
    private val maxCacheEntries: Int = MAX_CACHE_ENTRIES,
    private val maxInFlight: Int = MAX_IN_FLIGHT,
    private val upstreamTimeoutMs: Long = DEFAULT_UPSTREAM_TIMEOUT_MS
) {
    private data class CacheKey(val domain: String, val qtype: Int)
    private data class CacheEntry(val responsePayload: ByteArray, val expiresAtUtcMs: Long)

    private val cacheLock = Any()
    private val cache = object : LinkedHashMap<CacheKey, CacheEntry>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<CacheKey, CacheEntry>?): Boolean {
            return size > maxCacheEntries
        }
    }

    private val inFlightSemaphore = Semaphore(maxInFlight)

    suspend fun processQuery(
        queryPayload: ByteArray,
        blocklist: DnsBlocklistSnapshot,
        upstreamServers: List<String>
    ): DnsForwardOutcome {
        val parsed = DnsPacketParser.parseDnsPayload(queryPayload)
            ?: return DnsForwardOutcome.Dropped("MALFORMED_DNS_QUERY")
        if (parsed.isResponse) {
            return DnsForwardOutcome.Dropped("NOT_A_QUERY")
        }

        val normalized = DnsPacketParser.normalizeDomain(parsed.qname)
            ?: return DnsForwardOutcome.Dropped("INVALID_QNAME")

        // 1. Evaluate security-only DNS policy first (never cached across blocklist updates)
        val decision = DnsPolicyEngine.evaluateDomain(
            rawDomain = normalized,
            userBlockedDomains = blocklist.userBlockedDomains,
            securityIndicatorDomains = blocklist.securityIndicatorDomains,
            rawQueryPayload = queryPayload
        )
        if (decision != null && decision.isBlocked) {
            val synthetic = decision.syntheticNxdomainBytes
                ?: DnsPacketParser.buildSyntheticNxdomainResponse(queryPayload)
                ?: return DnsForwardOutcome.Dropped("SYNTHETIC_NXDOMAIN_BUILD_FAILED")
            return DnsForwardOutcome.Blocked(
                domain = decision.normalizedDomain,
                qtype = parsed.qtype,
                decision = decision,
                responsePayload = synthetic,
                isSynthetic = true
            )
        }

        // 2. Check bounded LRU TTL cache
        val now = clock.nowUtcMs()
        val cacheKey = CacheKey(normalized, parsed.qtype)
        val cachedPayload = lookupCache(cacheKey, now)
        if (cachedPayload != null) {
            return DnsForwardOutcome.CachedAllowed(
                domain = normalized,
                qtype = parsed.qtype,
                responsePayload = IpUdpDnsCodec.patchTransactionId(cachedPayload, parsed.transactionId)
            )
        }

        // 3. Filter upstream DNS list for loop prevention
        val safeUpstreams = sanitizeUpstreams(upstreamServers)
        if (safeUpstreams.isEmpty()) {
            return DnsForwardOutcome.UpstreamFailed(
                domain = normalized,
                qtype = parsed.qtype,
                reason = "NO_SAFE_UPSTREAM_DNS",
                fallbackResponsePayload = IpUdpDnsCodec.buildSyntheticServfailResponse(queryPayload)
            )
        }

        // 4. Enforce bounded concurrency cap so floods never exhaust threads/sockets
        if (!inFlightSemaphore.tryAcquire()) {
            return DnsForwardOutcome.UpstreamFailed(
                domain = normalized,
                qtype = parsed.qtype,
                reason = "CONCURRENCY_LIMIT_REACHED",
                fallbackResponsePayload = IpUdpDnsCodec.buildSyntheticServfailResponse(queryPayload)
            )
        }

        try {
            for (upstream in safeUpstreams) {
                val startMs = clock.nowUtcMs()
                val response = try {
                    upstreamTransport.forward(upstream, queryPayload, upstreamTimeoutMs)
                } catch (_: Throwable) {
                    null
                }
                if (response != null && isValidMatchingResponse(queryPayload, parsed.transactionId, response)) {
                    val latencyMs = (clock.nowUtcMs() - startMs).coerceAtLeast(0L)
                    maybeCacheResponse(cacheKey, response, clock.nowUtcMs())
                    return DnsForwardOutcome.ForwardedAllowed(
                        domain = normalized,
                        qtype = parsed.qtype,
                        upstreamIp = upstream,
                        responsePayload = response,
                        latencyMs = latencyMs
                    )
                }
            }
            return DnsForwardOutcome.UpstreamFailed(
                domain = normalized,
                qtype = parsed.qtype,
                reason = "UPSTREAM_TIMEOUT_OR_INVALID_RESPONSE",
                fallbackResponsePayload = IpUdpDnsCodec.buildSyntheticServfailResponse(queryPayload)
            )
        } finally {
            inFlightSemaphore.release()
        }
    }

    fun clearCache() {
        synchronized(cacheLock) {
            cache.clear()
        }
    }

    fun cacheSize(): Int = synchronized(cacheLock) { cache.size }

    private fun lookupCache(key: CacheKey, nowUtcMs: Long): ByteArray? {
        synchronized(cacheLock) {
            val entry = cache[key] ?: return null
            if (entry.expiresAtUtcMs <= nowUtcMs) {
                cache.remove(key)
                return null
            }
            return entry.responsePayload
        }
    }

    private fun maybeCacheResponse(key: CacheKey, response: ByteArray, nowUtcMs: Long) {
        val rawTtl = IpUdpDnsCodec.extractMinAnswerTtlSeconds(response) ?: return
        val clampedTtlSec = rawTtl.coerceIn(MIN_CACHE_TTL_SEC, MAX_CACHE_TTL_SEC)
        synchronized(cacheLock) {
            cache[key] = CacheEntry(
                responsePayload = response.copyOf(),
                expiresAtUtcMs = nowUtcMs + clampedTtlSec * 1_000L
            )
        }
    }

    private fun isValidMatchingResponse(
        query: ByteArray,
        expectedTxId: Int,
        response: ByteArray
    ): Boolean {
        if (response.size < 12 || response.size > 4000) return false
        val respTxId = ((response[0].toInt() and 0xFF) shl 8) or (response[1].toInt() and 0xFF)
        if (respTxId != expectedTxId) return false
        val flags = ((response[2].toInt() and 0xFF) shl 8) or (response[3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        return isResponse && query.size >= 12
    }

    companion object {
        const val VIRTUAL_TUN_IPV4 = "10.215.173.1"
        const val VIRTUAL_DNS_IPV4 = "10.215.173.2"
        const val VIRTUAL_TUN_IPV6 = "fd00:215:173::1"
        const val VIRTUAL_DNS_IPV6 = "fd00:215:173::2"
        const val DEFAULT_UPSTREAM_TIMEOUT_MS = 3_000L
        const val MAX_CACHE_ENTRIES = 512
        const val MIN_CACHE_TTL_SEC = 15L
        const val MAX_CACHE_TTL_SEC = 300L
        const val MAX_IN_FLIGHT = 32

        fun sanitizeUpstreams(candidates: List<String>): List<String> =
            candidates
                .map { it.trim().removePrefix("/") }
                .filter { it.isNotEmpty() && !isDisallowedUpstream(it) }
                .distinct()

        fun isDisallowedUpstream(ip: String): Boolean {
            val lower = ip.lowercase()
            if (lower == VIRTUAL_TUN_IPV4 || lower == VIRTUAL_DNS_IPV4) return true
            if (lower == VIRTUAL_TUN_IPV6 || lower == VIRTUAL_DNS_IPV6) return true
            if (lower == "0.0.0.0" || lower == "::" || lower == "::1") return true
            if (lower.startsWith("127.")) return true
            return false
        }
    }
}
