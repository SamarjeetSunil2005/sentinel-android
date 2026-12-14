package com.example.sentinel.domain.platform

import com.example.sentinel.engine.url.SafeFetchSummary

/**
 * Opt-in, SSRF-hardened remote destination inspector contract.
 * Implementations MUST enforce scheme allowlist, userinfo stripping, DNS resolution + IP pinning,
 * private/loopback/metadata IP blocking, no cookies/redirects/WebView/JS, and hop/size/time caps.
 */
interface LinkSafeFetcher {
    suspend fun inspectDestination(url: String): SafeFetchSummary
}
