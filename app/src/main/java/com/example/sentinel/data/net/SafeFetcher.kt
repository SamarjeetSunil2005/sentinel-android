package com.example.sentinel.data.net

import com.example.sentinel.domain.platform.LinkSafeFetcher
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.example.sentinel.engine.url.IpAddressPolicy
import com.example.sentinel.engine.url.RedirectHop
import com.example.sentinel.engine.url.SafeFetchSummary
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.CookieJar
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

fun interface DnsLookup {
    @Throws(UnknownHostException::class)
    fun lookup(hostname: String): List<InetAddress>
}

/**
 * SSRF- and DNS-rebinding-hardened HTTP/HTTPS destination inspector implementing docs/SAFE_FETCHER_DESIGN.md.
 *
 * Security invariants:
 * - Strictly opt-in (invoked only after explicit per-check user confirmation).
 * - HTTP/HTTPS schemes only; strips embedded userinfo before connecting.
 * - Resolves ALL DNS records via [dnsLookup] and validates EVERY IP with [IpAddressPolicy].
 * - Pins the validated IP into OkHttp's per-hop [Dns] so OkHttp cannot perform a second DNS lookup
 *   (prevents TOCTOU DNS rebinding).
 * - Disables automatic redirects, cookies, system proxy, and never renders HTML or JavaScript.
 * - Follows at most [MAX_REDIRECTS] (5) hops manually with loop detection and full re-validation on every hop.
 * - Redacts query parameter values before storing URLs in [RedirectHop] or [SafeFetchSummary].
 * - Enforces 5s connect/read timeouts, 15s total call timeout, and 64 KiB body cap with immediate call abort.
 * - Respects coroutine cancellation by cancelling in-flight OkHttp calls immediately.
 */
class SafeFetcher(
    private val dnsLookup: DnsLookup = DnsLookup { host -> InetAddress.getAllByName(host).toList() },
    private val baseClient: OkHttpClient = defaultBaseClient()
) : LinkSafeFetcher {

    override suspend fun inspectDestination(url: String): SafeFetchSummary {
        val hops = mutableListOf<RedirectHop>()
        val visited = mutableSetOf<String>()
        var currentRaw = url.trim()
        var initialScheme: String? = null
        var downgradedToHttp = false

        for (hopIndex in 0..MAX_REDIRECTS) {
            val parsed = parseAndSanitizeUrl(currentRaw)
                ?: return SafeFetchSummary(
                    attempted = true,
                    completed = false,
                    blockedByPolicy = true,
                    blockReason = "Blocked: only valid http:// or https:// web addresses can be inspected.",
                    redirectChain = hops,
                    downgradedToHttp = downgradedToHttp
                )

            if (initialScheme == null) {
                initialScheme = parsed.scheme
            } else if (initialScheme == "https" && parsed.scheme == "http") {
                downgradedToHttp = true
            }

            val fullUrlKey = parsed.toString()
            val redactedUrl = redactHttpUrl(parsed)
            if (!visited.add(fullUrlKey)) {
                return SafeFetchSummary(
                    attempted = true,
                    completed = false,
                    blockedByPolicy = true,
                    blockReason = "Blocked: redirect loop detected at ${parsed.host}.",
                    finalUrl = redactedUrl,
                    finalHost = parsed.host,
                    redirectChain = hops,
                    downgradedToHttp = downgradedToHttp
                )
            }

            // 1. Validate IP literal directly if host is an IP (including obfuscated forms & scoped IPv6)
            val literalDecision = IpAddressPolicy.parseHostIpLiteral(parsed.host)
            if (literalDecision != null && !literalDecision.allowed) {
                hops.add(
                    RedirectHop(
                        url = redactedUrl,
                        resolvedIp = literalDecision.normalizedIp,
                        blockedByPolicy = true,
                        blockReason = literalDecision.blockReason
                    )
                )
                return SafeFetchSummary(
                    attempted = true,
                    completed = false,
                    blockedByPolicy = true,
                    blockReason = "Blocked private or restricted address (${literalDecision.normalizedIp}): ${literalDecision.blockReason}",
                    finalUrl = redactedUrl,
                    finalHost = parsed.host,
                    resolvedIp = literalDecision.normalizedIp,
                    redirectChain = hops,
                    downgradedToHttp = downgradedToHttp
                )
            }

            // 2. Resolve DNS and verify ALL returned addresses before connecting
            val resolvedAddresses = try {
                dnsLookup.lookup(parsed.host)
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: UnknownHostException) {
                return SafeFetchSummary(
                    attempted = true,
                    completed = false,
                    blockedByPolicy = false,
                    finalUrl = redactedUrl,
                    finalHost = parsed.host,
                    redirectChain = hops,
                    errorMessage = "Could not resolve domain '${parsed.host}'.",
                    downgradedToHttp = downgradedToHttp
                )
            }

            if (resolvedAddresses.isEmpty()) {
                return SafeFetchSummary(
                    attempted = true,
                    completed = false,
                    blockedByPolicy = false,
                    finalUrl = redactedUrl,
                    finalHost = parsed.host,
                    redirectChain = hops,
                    errorMessage = "No DNS records found for '${parsed.host}'.",
                    downgradedToHttp = downgradedToHttp
                )
            }

            val blockedAddress = resolvedAddresses
                .map { it to IpAddressPolicy.evaluate(it) }
                .firstOrNull { !it.second.allowed }

            if (blockedAddress != null) {
                val decision = blockedAddress.second
                hops.add(
                    RedirectHop(
                        url = redactedUrl,
                        resolvedIp = decision.normalizedIp,
                        blockedByPolicy = true,
                        blockReason = decision.blockReason
                    )
                )
                return SafeFetchSummary(
                    attempted = true,
                    completed = false,
                    blockedByPolicy = true,
                    blockReason = "Blocked resolved address (${decision.normalizedIp}): ${decision.blockReason}",
                    finalUrl = redactedUrl,
                    finalHost = parsed.host,
                    resolvedIp = decision.normalizedIp,
                    redirectChain = hops,
                    downgradedToHttp = downgradedToHttp
                )
            }

            val pinnedAddress = resolvedAddresses.first()
            val pinnedIp = IpAddressPolicy.evaluate(pinnedAddress).normalizedIp

            // 3. Build single-hop client pinned to the already-validated IP (prevents DNS rebinding)
            val pinnedClient = baseClient.newBuilder()
                .dns(object : Dns {
                    override fun lookup(hostname: String): List<InetAddress> {
                        if (!hostname.equals(parsed.host, ignoreCase = true)) {
                            throw UnknownHostException("Unexpected hostname during pinned hop: $hostname")
                        }
                        return listOf(pinnedAddress)
                    }
                })
                .build()

            val headRequest = Request.Builder()
                .url(parsed)
                .head()
                .header("User-Agent", SAFE_USER_AGENT)
                .header("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")
                .build()

            val headCall = pinnedClient.newCall(headRequest)
            val headResponse = try {
                executeCancellable(headCall)
            } catch (ce: CancellationException) {
                throw ce
            } catch (ioe: IOException) {
                return SafeFetchSummary(
                    attempted = true,
                    completed = false,
                    blockedByPolicy = false,
                    finalUrl = redactedUrl,
                    finalHost = parsed.host,
                    resolvedIp = pinnedIp,
                    redirectChain = hops,
                    errorMessage = "Connection failed: ${DiagnosticRedactor.sanitizeText(ioe.message ?: "network unreachable")}",
                    downgradedToHttp = downgradedToHttp
                )
            }

            // 4. If HEAD returns 405 Method Not Allowed or 501 Not Implemented, fall back once to bounded GET
            var usedGetFallback = false
            var fallbackTitle: String? = null
            var effectiveCode: Int
            var effectiveLocation: String?
            var effectiveContentType: String?

            val headCode = headResponse.code
            if (headCode == 405 || headCode == 501) {
                headResponse.close()
                usedGetFallback = true
                val getRequest = Request.Builder()
                    .url(parsed)
                    .get()
                    .header("User-Agent", SAFE_USER_AGENT)
                    .header("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")
                    .header("Range", "bytes=0-${MAX_BODY_BYTES - 1}")
                    .build()
                val getCall = pinnedClient.newCall(getRequest)
                val getResp = try {
                    executeCancellable(getCall)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (ioe: IOException) {
                    return SafeFetchSummary(
                        attempted = true,
                        completed = false,
                        blockedByPolicy = false,
                        finalUrl = redactedUrl,
                        finalHost = parsed.host,
                        resolvedIp = pinnedIp,
                        redirectChain = hops,
                        errorMessage = "Connection failed: ${DiagnosticRedactor.sanitizeText(ioe.message ?: "network unreachable")}",
                        downgradedToHttp = downgradedToHttp
                    )
                }
                getResp.use { resp ->
                    effectiveCode = resp.code
                    effectiveLocation = resp.header("Location")
                    effectiveContentType = resp.header("Content-Type")?.substringBefore(';')?.trim()
                    if (effectiveCode in 200..299 && effectiveContentType?.contains("html", ignoreCase = true) == true) {
                        fallbackTitle = readBoundedHtmlTitle(resp, getCall)
                    } else {
                        getCall.cancel()
                    }
                }
            } else {
                headResponse.use { resp ->
                    effectiveCode = resp.code
                    effectiveLocation = resp.header("Location")
                    effectiveContentType = resp.header("Content-Type")?.substringBefore(';')?.trim()
                }
            }

            hops.add(
                RedirectHop(
                    url = redactedUrl,
                    statusCode = effectiveCode,
                    resolvedIp = pinnedIp,
                    blockedByPolicy = false
                )
            )

            if (effectiveCode in REDIRECT_CODES && !effectiveLocation.isNullOrBlank()) {
                if (hopIndex >= MAX_REDIRECTS) {
                    return SafeFetchSummary(
                        attempted = true,
                        completed = false,
                        blockedByPolicy = true,
                        blockReason = "Stopped after maximum of $MAX_REDIRECTS redirects.",
                        finalUrl = redactedUrl,
                        finalHost = parsed.host,
                        resolvedIp = pinnedIp,
                        httpStatusCode = effectiveCode,
                        redirectChain = hops,
                        downgradedToHttp = downgradedToHttp
                    )
                }
                val nextUrl = parsed.resolve(effectiveLocation)
                    ?: return SafeFetchSummary(
                        attempted = true,
                        completed = false,
                        blockedByPolicy = true,
                        blockReason = "Blocked: redirect target used an unsupported or invalid link.",
                        finalUrl = redactedUrl,
                        finalHost = parsed.host,
                        resolvedIp = pinnedIp,
                        httpStatusCode = effectiveCode,
                        redirectChain = hops,
                        downgradedToHttp = downgradedToHttp
                    )
                if (nextUrl.scheme != "http" && nextUrl.scheme != "https") {
                    return SafeFetchSummary(
                        attempted = true,
                        completed = false,
                        blockedByPolicy = true,
                        blockReason = "Blocked: redirect target used non-web scheme '${nextUrl.scheme}'.",
                        finalUrl = redactedUrl,
                        finalHost = parsed.host,
                        resolvedIp = pinnedIp,
                        httpStatusCode = effectiveCode,
                        redirectChain = hops,
                        downgradedToHttp = downgradedToHttp
                    )
                }
                currentRaw = nextUrl.toString()
            } else {
                val pageTitle = when {
                    usedGetFallback -> fallbackTitle
                    effectiveCode in 200..299 && effectiveContentType?.contains("html", ignoreCase = true) == true ->
                        fetchBoundedTitle(pinnedClient, parsed)
                    else -> null
                }
                return SafeFetchSummary(
                    attempted = true,
                    completed = true,
                    blockedByPolicy = false,
                    finalUrl = redactedUrl,
                    finalHost = parsed.host,
                    resolvedIp = pinnedIp,
                    httpStatusCode = effectiveCode,
                    contentType = effectiveContentType,
                    pageTitle = pageTitle,
                    redirectChain = hops,
                    downgradedToHttp = downgradedToHttp
                )
            }
        }

        return SafeFetchSummary(
            attempted = true,
            completed = false,
            blockedByPolicy = true,
            blockReason = "Stopped after maximum of $MAX_REDIRECTS redirects.",
            redirectChain = hops,
            downgradedToHttp = downgradedToHttp
        )
    }

    private suspend fun executeCancellable(call: Call): Response =
        suspendCancellableCoroutine { cont ->
            cont.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    if (cont.isActive) {
                        cont.resumeWithException(e)
                    }
                }

                override fun onResponse(call: Call, response: Response) {
                    if (cont.isActive) {
                        cont.resume(response)
                    } else {
                        response.close()
                    }
                }
            })
        }

    private suspend fun fetchBoundedTitle(client: OkHttpClient, url: HttpUrl): String? {
        val getReq = Request.Builder()
            .url(url)
            .get()
            .header("User-Agent", SAFE_USER_AGENT)
            .header("Range", "bytes=0-${MAX_BODY_BYTES - 1}")
            .build()
        val call = client.newCall(getReq)
        return try {
            executeCancellable(call).use { resp ->
                readBoundedHtmlTitle(resp, call)
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            null
        }
    }

    private fun readBoundedHtmlTitle(resp: Response, call: Call): String? {
        val body = resp.body ?: return null
        val buf = ByteArray(MAX_BODY_BYTES)
        var total = 0
        var zeroReads = 0
        var hitCap = false
        body.byteStream().use { stream ->
            while (total < MAX_BODY_BYTES) {
                val read = stream.read(buf, total, MAX_BODY_BYTES - total)
                if (read == -1) break
                if (read == 0) {
                    zeroReads++
                    if (zeroReads >= MAX_CONSECUTIVE_ZERO_READS) break
                    continue
                }
                zeroReads = 0
                total += read
            }
            if (total >= MAX_BODY_BYTES) {
                hitCap = true
            }
        }
        if (hitCap) {
            // Abort oversized stream immediately so OkHttp does not drain remaining body bytes
            call.cancel()
        }
        val text = String(buf, 0, total, Charsets.UTF_8)
        return TITLE_REGEX.find(text)?.groupValues?.getOrNull(1)
            ?.replace(Regex("\\s+"), " ")
            ?.trim()
            ?.take(120)
            ?.takeIf { it.isNotBlank() }
    }

    private fun parseAndSanitizeUrl(raw: String): HttpUrl? {
        val parsed = raw.toHttpUrlOrNull() ?: return null
        if (parsed.scheme != "http" && parsed.scheme != "https") return null
        // Always strip embedded userinfo credentials and fragments
        return parsed.newBuilder()
            .username("")
            .password("")
            .fragment(null)
            .build()
    }

    companion object {
        const val MAX_REDIRECTS = 5
        const val MAX_BODY_BYTES = 64 * 1024
        const val SAFE_USER_AGENT = "SentinelSafeInspector/1.0"
        private const val MAX_CONSECUTIVE_ZERO_READS = 32
        private val REDIRECT_CODES = setOf(301, 302, 303, 307, 308)
        private val TITLE_REGEX = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))

        internal fun redactHttpUrl(url: HttpUrl): String {
            val hostFormatted = if (url.host.contains(':') && !url.host.startsWith("[")) "[${url.host}]" else url.host
            val defaultPort = HttpUrl.defaultPort(url.scheme)
            val portPart = if (url.port == defaultPort) "" else ":${url.port}"
            val path = url.encodedPath.ifEmpty { "/" }
            val queryNames = url.queryParameterNames.toList()
            val redactedQuery = if (queryNames.isEmpty()) {
                ""
            } else {
                "?" + queryNames.joinToString("&") { "$it=<redacted>" }
            }
            return "${url.scheme}://$hostFormatted$portPart$path$redactedQuery"
        }

        fun defaultBaseClient(): OkHttpClient = OkHttpClient.Builder()
            .proxy(Proxy.NO_PROXY)
            .cookieJar(CookieJar.NO_COOKIES)
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(5, TimeUnit.SECONDS)
            .readTimeout(5, TimeUnit.SECONDS)
            .writeTimeout(5, TimeUnit.SECONDS)
            .callTimeout(15, TimeUnit.SECONDS)
            .build()
    }
}
