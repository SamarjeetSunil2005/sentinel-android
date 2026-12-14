package com.example.sentinel.engine.file

enum class ExtractedIocType(val displayName: String) {
    URL("Web link"),
    DOMAIN("Domain"),
    IPV4("IPv4 address"),
    IPV6("IPv6 address"),
    SHA256("SHA-256 hash"),
    SHA1("SHA-1 hash"),
    MD5("MD5 hash")
}

data class ExtractedIoc(
    val type: ExtractedIocType,
    val value: String,
    val normalizedValue: String,
    val sourceOffset: Long
)

data class IocExtractionResult(
    val iocs: List<ExtractedIoc>,
    val scannedStringCount: Int
)

/**
 * Pure Kotlin Indicator-of-Compromise (IOC) extractor operating over extracted strings.
 *
 * Uses strict validation to suppress common binary noise (e.g., version numbers `v1.2.3.4`,
 * filenames like `icon.png`, or trivial zero/repeated hex sequences).
 */
object IocExtractor {

    private val URL_REGEX = Regex(
        """https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,512}""",
        RegexOption.IGNORE_CASE
    )

    private val DOMAIN_REGEX = Regex(
        """(?<![A-Za-z0-9@._\-/])([A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+)(?![A-Za-z0-9._\-])"""
    )

    private val IPV4_REGEX = Regex(
        """(?<![A-Za-z0-9.])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![A-Za-z0-9.])"""
    )

    private val IPV6_REGEX = Regex(
        """(?<![A-Fa-f0-9:])((?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f]{1,4}:){0,5}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4})(?![A-Fa-f0-9:])"""
    )

    private val HEX_HASH_REGEX = Regex("""(?<![A-Fa-f0-9])([A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})(?![A-Fa-f0-9])""")

    /** Common file/code/asset suffixes that look syntactically like domains in binaries. */
    private val NON_DOMAIN_FILE_SUFFIXES = setOf(
        "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp",
        "xml", "json", "txt", "log", "csv", "yml", "yaml", "ini", "cfg", "conf", "prop", "properties",
        "kt", "java", "class", "dex", "so", "dll", "exe", "bin", "dat", "db", "sqlite",
        "apk", "zip", "jar", "tar", "gz", "rar", "7z", "pdf", "doc", "docx", "xls", "xlsx",
        "mp3", "mp4", "wav", "ogg", "ttf", "otf", "woff", "css", "js", "html", "htm", "php", "jsp", "py", "sh",
        "h", "c", "cpp", "o", "a", "pb", "proto", "arsc", "rsa", "sf", "mf"
    )

    /** Curated TLD set for reducing false-positive binary strings like `android.widget.text`. */
    private val COMMON_TLDS = setOf(
        "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "ai", "app", "dev", "me", "tv",
        "info", "biz", "xyz", "top", "site", "online", "tech", "cloud", "store", "shop", "pro",
        "live", "link", "click", "page", "news", "blog", "club", "icu", "vip", "work", "space",
        "us", "uk", "ca", "de", "fr", "jp", "cn", "ru", "in", "br", "au", "nl", "es", "it", "se",
        "ch", "pl", "kr", "sg", "hk", "tw", "ua", "tr", "id", "vn", "mx", "ar", "za", "nz", "eu",
        "onion", "ly", "gg", "to", "cc", "tk", "ml", "ga", "cf", "gq", "pw", "su", "ws"
    )

    fun extract(
        strings: List<ExtractedString>,
        maxIocs: Int = 200
    ): IocExtractionResult {
        val results = ArrayList<ExtractedIoc>()
        val seen = HashSet<String>()

        fun addIoc(type: ExtractedIocType, raw: String, norm: String, offset: Long) {
            if (results.size >= maxIocs) return
            val key = "${type.name}:$norm"
            if (seen.add(key)) {
                results.add(ExtractedIoc(type, raw, norm, offset))
            }
        }

        for (item in strings) {
            if (results.size >= maxIocs) break
            val text = item.value

            // 1. URLs
            for (match in URL_REGEX.findAll(text)) {
                val cleaned = match.value.trimEnd('.', ',', ';', ')', ']', '>', '"', '\'')
                if (cleaned.length >= 10) {
                    val host = extractHostFromUrl(cleaned)
                    if (host != null) {
                        addIoc(ExtractedIocType.URL, cleaned, cleaned, item.offset)
                        if (isPlausibleDomain(host)) {
                            addIoc(ExtractedIocType.DOMAIN, host, host.lowercase(), item.offset)
                        }
                    }
                }
            }

            // 2. IPv4 addresses (skip version-prefixed strings like v1.2.3.4 or version=1.2.3.4)
            for (match in IPV4_REGEX.findAll(text)) {
                val ip = match.groupValues[1]
                val prefixWindow = text.substring(maxOf(0, match.range.first - 10), match.range.first).lowercase()
                val looksLikeVersion = prefixWindow.endsWith("v") ||
                    prefixWindow.contains("ver") ||
                    prefixWindow.contains("sdk") ||
                    ip == "0.0.0.0" || ip == "1.0.0.0"
                if (!looksLikeVersion) {
                    addIoc(ExtractedIocType.IPV4, ip, ip, item.offset)
                }
            }

            // 3. IPv6 addresses
            for (match in IPV6_REGEX.findAll(text)) {
                val candidate = match.groupValues[1]
                if (isValidIpv6Candidate(candidate)) {
                    addIoc(ExtractedIocType.IPV6, candidate, candidate.lowercase(), item.offset)
                }
            }

            // 4. Standalone domains
            for (match in DOMAIN_REGEX.findAll(text)) {
                val candidate = match.groupValues[1].lowercase()
                if (isPlausibleDomain(candidate)) {
                    addIoc(ExtractedIocType.DOMAIN, candidate, candidate, item.offset)
                }
            }

            // 5. Cryptographic hashes (MD5 / SHA-1 / SHA-256)
            for (match in HEX_HASH_REGEX.findAll(text)) {
                val hex = match.groupValues[1].lowercase()
                if (!isPlausibleHash(hex)) continue
                val type = when (hex.length) {
                    64 -> ExtractedIocType.SHA256
                    40 -> ExtractedIocType.SHA1
                    32 -> ExtractedIocType.MD5
                    else -> continue
                }
                addIoc(type, hex, hex, item.offset)
            }
        }

        return IocExtractionResult(
            iocs = results,
            scannedStringCount = strings.size
        )
    }

    private fun extractHostFromUrl(url: String): String? {
        val afterScheme = url.substringAfter("://", "")
        if (afterScheme.isBlank()) return null
        val authority = afterScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        val hostPort = authority.substringAfterLast('@')
        val host = if (hostPort.startsWith("[")) {
            hostPort.substringAfter('[').substringBefore(']')
        } else {
            hostPort.substringBefore(':')
        }
        return host.takeIf { it.isNotBlank() && it.length <= 253 }
    }

    private fun isPlausibleDomain(candidate: String): Boolean {
        if (candidate.length < 4 || candidate.length > 253) return false
        if (candidate.startsWith('.') || candidate.endsWith('.')) return false
        val labels = candidate.split('.')
        if (labels.size < 2 || labels.size > 6) return false
        // Skip Java/Android reverse-DNS package prefixes like com.android.foo or org.apache.foo
        if (labels.size >= 3 && labels.first() in setOf("com", "org", "net", "io", "android", "androidx", "java", "javax", "kotlin", "kotlinx")) {
            return false
        }
        val tld = labels.last()
        if (tld in NON_DOMAIN_FILE_SUFFIXES) return false
        if (tld !in COMMON_TLDS && !tld.startsWith("xn--")) return false
        if (labels.all { it.all(Char::isDigit) }) return false
        return labels.all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                !label.startsWith('-') && !label.endsWith('-') &&
                label.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    private fun isValidIpv6Candidate(value: String): Boolean {
        if (value.length < 4 || value.length > 39) return false
        if (!value.contains(':')) return false
        // Exclude simple timestamps like 12:34:56 (all-decimal 2-digit groups)
        val parts = value.split(':')
        if (parts.size == 3 && parts.all { it.length == 2 && it.all(Char::isDigit) }) return false
        val doubleColonCount = value.windowed(2).count { it == "::" }
        if (doubleColonCount > 1) return false
        return parts.size in 3..8
    }

    private fun isPlausibleHash(hex: String): Boolean {
        // Reject trivial runs (all zeros, single repeated nibble, or purely decimal strings)
        val distinctChars = hex.toSet()
        if (distinctChars.size < 5) return false
        if (hex.all { it.isDigit() }) return false
        return true
    }
}
