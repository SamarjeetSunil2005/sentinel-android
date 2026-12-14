package com.example.sentinel.engine.diagnostics

import com.example.sentinel.engine.common.CanonicalJson

/**
 * Pure-Kotlin privacy sanitizer and secret redactor for diagnostic logs, step details,
 * exception stack summaries, and exported reports (OBSERVABILITY_AND_LOGGING spec §8).
 *
 * Strictly redacts:
 * - content:// and file:// URIs
 * - absolute filesystem paths (/data/, /storage/, /sdcard/, /Users/, C:\...)
 * - API keys, bearer tokens, passwords, cookies, Authorization headers
 * - full URLs with credentials or query strings
 * - SSID/BSSID/MAC addresses
 */
object DiagnosticRedactor {
    const val MAX_MESSAGE_CHARS = 480
    const val MAX_DETAIL_JSON_CHARS = 2048
    const val MAX_STACK_SUMMARY_CHARS = 600

    private val uriPattern = Regex(
        "(?i)\\b(content|file|android\\.resource)://[^\\s\"'<>]+"
    )
    private val urlWithCredsOrQueryPattern = Regex(
        "(?i)\\bhttps?://[^\\s\"'<>]+"
    )
    private val absolutePathPattern = Regex(
        "(?:/(?:data|storage|sdcard|mnt|emulated|proc|vendor|system|Users|home|var|tmp)/[^\\s\"'<>:,;)]+|[A-Za-z]:\\\\[^\\s\"'<>:,;)]+)"
    )
    private val authHeaderPattern = Regex(
        "(?i)\\b(authorization|cookie|set-cookie|x-api-key|proxy-authorization)\\s*[:=]\\s*[^\\r\\n,;\"']+"
    )
    private val bearerPattern = Regex(
        "(?i)\\b(bearer|basic)\\s+[A-Za-z0-9._~+/=-]{6,}"
    )
    private val secretKeyValuePattern = Regex(
        "(?i)\\b(api[_-]?key|access[_-]?token|refresh[_-]?token|secret|password|passwd|pwd|token|session[_-]?id|ssid|bssid)\\s*[:=]\\s*[^\\s,&;\"']+"
    )
    private val wifiPayloadPattern = Regex(
        "(?i)WIFI:[^\\s\"']+"
    )
    private val macAddressPattern = Regex(
        "(?i)\\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\\b"
    )
    private val longTokenPattern = Regex(
        "\\b(?:sk|pk|AIza|ghp|gho|xoxb|xoxp)[A-Za-z0-9_\\-]{12,}\\b"
    )

    fun sanitizeMessage(raw: String?, maxLength: Int = MAX_MESSAGE_CHARS): String {
        if (raw.isNullOrBlank()) return ""
        var text = raw.replace('\r', ' ').replace('\n', ' ').trim()
        text = wifiPayloadPattern.replace(text, "WIFI:[REDACTED]")
        text = uriPattern.replace(text, "[URI_REDACTED]")
        text = urlWithCredsOrQueryPattern.replace(text) { match ->
            redactUrlReference(match.value)
        }
        text = authHeaderPattern.replace(text) { m -> "${m.groupValues[1]}=[REDACTED]" }
        text = bearerPattern.replace(text) { m -> "${m.groupValues[1]} [REDACTED]" }
        text = secretKeyValuePattern.replace(text) { m -> "${m.groupValues[1]}=[REDACTED]" }
        text = longTokenPattern.replace(text, "[SECRET_REDACTED]")
        text = macAddressPattern.replace(text, "[MAC_REDACTED]")
        text = absolutePathPattern.replace(text, "[PATH_REDACTED]")
        return if (text.length > maxLength) text.take(maxLength - 1) + "…" else text
    }

    fun sanitizeText(raw: String?, maxLength: Int = MAX_MESSAGE_CHARS): String =
        sanitizeMessage(raw, maxLength)

    /**
     * Reduces a URL to scheme + host only (dropping embedded credentials, paths, queries, and fragments).
     */
    fun redactUrlReference(rawUrl: String): String {
        val trimmed = rawUrl.trim()
        val scheme = trimmed.substringBefore("://", "").lowercase()
        if (scheme !in setOf("http", "https")) return "[URL_REDACTED]"
        val afterScheme = trimmed.substringAfter("://", "")
        val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        val hostPort = authority.substringAfterLast('@')
        val host = hostPort.substringBefore(':').lowercase()
        return if (host.isBlank()) "$scheme://[HOST_REDACTED]" else "$scheme://$host/[REDACTED]"
    }

    fun sanitizeDetailsMap(fields: Map<String, Any?>): String {
        if (fields.isEmpty()) return "{}"
        val clean = LinkedHashMap<String, Any?>()
        val sensitiveKeys = setOf(
            "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
            "cookie", "authorization", "raw_uri", "uri", "path", "file_bytes",
            "content", "payload", "ssid", "bssid", "location", "query", "raw_url"
        )
        for ((k, v) in fields) {
            val keyLower = k.lowercase()
            if (sensitiveKeys.any { keyLower.contains(it) }) {
                clean[k] = "[REDACTED]"
                continue
            }
            clean[k] = when (v) {
                null, is Boolean, is Int, is Long, is Double, is Float -> v
                is String -> sanitizeMessage(v, maxLength = 200)
                is Iterable<*> -> v.take(20).map { item ->
                    when (item) {
                        null, is Boolean, is Int, is Long -> item
                        else -> sanitizeMessage(item.toString(), maxLength = 120)
                    }
                }
                else -> sanitizeMessage(v.toString(), maxLength = 200)
            }
        }
        val encoded = CanonicalJson.encodeCanonicalObject(clean)
        return if (encoded.length <= MAX_DETAIL_JSON_CHARS) {
            encoded
        } else {
            CanonicalJson.encodeCanonicalObject(
                mapOf(
                    "truncated" to true,
                    "originalLength" to encoded.length,
                    "preview" to encoded.take(MAX_DETAIL_JSON_CHARS - 80)
                )
            )
        }
    }

    fun sanitizeExceptionType(throwable: Throwable?): String? {
        if (throwable == null) return null
        return throwable::class.simpleName ?: "Exception"
    }

    /**
     * Produces a bounded, path-redacted top-of-stack summary containing ONLY class/method/line frames
     * (never raw exception messages, which may contain file paths or user strings).
     */
    fun sanitizeStackSummary(throwable: Throwable?, maxFrames: Int = 5): String? {
        if (throwable == null) return null
        val type = sanitizeExceptionType(throwable) ?: "Exception"
        val frames = throwable.stackTrace
            .take(maxFrames)
            .joinToString(" <- ") { frame ->
                val simpleClass = frame.className.substringAfterLast('.')
                val line = if (frame.lineNumber > 0) ":${frame.lineNumber}" else ""
                "$simpleClass.${frame.methodName}($line)"
            }
        val raw = if (frames.isBlank()) type else "$type @ $frames"
        return sanitizeMessage(raw, maxLength = MAX_STACK_SUMMARY_CHARS)
    }

    /**
     * Ensures fatal JVM errors are never swallowed as ordinary operational errors.
     */
    fun isFatalError(t: Throwable): Boolean =
        t is VirtualMachineError || t is ThreadDeath || t is LinkageError
}
