package com.example.sentinel.engine.url

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

data class IpPolicyDecision(
    val allowed: Boolean,
    val normalizedIp: String,
    val blockReason: String? = null
)

/**
 * Pure-Kotlin SSRF IP policy evaluator covering IPv4, obfuscated IPv4 literals
 * (decimal integer, hex, octal, shorthand), IPv6, IPv4-mapped IPv6 (::ffff:0:0/96),
 * and NAT64 well-known prefix (64:ff9b::/96).
 */
object IpAddressPolicy {

    fun evaluate(address: InetAddress): IpPolicyDecision {
        return when (address) {
            is Inet4Address -> evaluateIpv4Bytes(address.address)
            is Inet6Address -> {
                val normalized = formatIpv6(address.address)
                if (address.scopeId != 0 || address.scopedInterface != null) {
                    IpPolicyDecision(
                        allowed = false,
                        normalizedIp = normalized,
                        blockReason = "Scoped IPv6 address with zone identifier is blocked."
                    )
                } else {
                    evaluateIpv6Bytes(address.address)
                }
            }
            else -> IpPolicyDecision(
                allowed = false,
                normalizedIp = address.hostAddress.orEmpty(),
                blockReason = "Unsupported network address family."
            )
        }
    }

    /**
     * Detects and normalizes IP literals in a URL host, including obfuscated forms:
     * - Standard dotted decimal: 127.0.0.1
     * - Single 32-bit decimal integer: 2130706433
     * - Hex / octal / shorthand IPv4: 0x7f000001, 0177.0.0.1, 127.1
     * - Bracketed or raw IPv6: [::1], [::ffff:127.0.0.1], ::ffff:7f00:1
     *
     * Returns null if [host] is a regular domain name rather than an IP literal.
     */
    fun parseHostIpLiteral(host: String): IpPolicyDecision? {
        val trimmed = host.trim().removePrefix("[").removeSuffix("]")
        if (trimmed.isEmpty()) return null

        // 1. Check IPv6 literal (contains ':')
        if (trimmed.contains(':')) {
            if (trimmed.contains('%')) {
                val base = trimmed.substringBefore('%')
                val bytes = parseIpv6LiteralBytes(base)
                val normalized = if (bytes != null) formatIpv6(bytes) else base
                return IpPolicyDecision(
                    allowed = false,
                    normalizedIp = normalized,
                    blockReason = "Scoped IPv6 zone identifiers (%) are blocked."
                )
            }
            val bytes = parseIpv6LiteralBytes(trimmed) ?: return null
            return evaluateIpv6Bytes(bytes)
        }

        // 2. Check standard or obfuscated IPv4 literal (1 to 4 numeric parts in dec/hex/oct)
        val ipv4Bytes = parseFlexibleIpv4Bytes(trimmed) ?: return null
        return evaluateIpv4Bytes(ipv4Bytes)
    }

    fun evaluateIpv4Bytes(bytes: ByteArray): IpPolicyDecision {
        require(bytes.size == 4)
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val b3 = bytes[3].toInt() and 0xFF
        val ip = "$b0.$b1.$b2.$b3"

        val reason = when {
            b0 == 0 -> "Unspecified / current network range (0.0.0.0/8)."
            b0 == 10 -> "Private RFC 1918 network (10.0.0.0/8)."
            b0 == 100 && b1 in 64..127 -> "Carrier-grade NAT shared range (100.64.0.0/10)."
            b0 == 127 -> "Loopback address (127.0.0.0/8)."
            b0 == 169 && b1 == 254 -> "Link-local / cloud metadata range (169.254.0.0/16)."
            b0 == 172 && b1 in 16..31 -> "Private RFC 1918 network (172.16.0.0/12)."
            b0 == 192 && b1 == 0 && b2 == 0 -> "IETF protocol assignments (192.0.0.0/24)."
            b0 == 192 && b1 == 0 && b2 == 2 -> "Documentation / TEST-NET-1 (192.0.2.0/24)."
            b0 == 192 && b1 == 88 && b2 == 99 -> "Deprecated 6to4 relay anycast range (192.88.99.0/24)."
            b0 == 192 && b1 == 168 -> "Private RFC 1918 network (192.168.0.0/16)."
            b0 == 198 && b1 in 18..19 -> "Benchmarking private range (198.18.0.0/15)."
            b0 == 198 && b1 == 51 && b2 == 100 -> "Documentation / TEST-NET-2 (198.51.100.0/24)."
            b0 == 203 && b1 == 0 && b2 == 113 -> "Documentation / TEST-NET-3 (203.0.113.0/24)."
            b0 in 224..239 -> "Multicast range (224.0.0.0/4)."
            b0 >= 240 -> "Reserved / broadcast range (240.0.0.0/4)."
            else -> null
        }
        return IpPolicyDecision(allowed = reason == null, normalizedIp = ip, blockReason = reason)
    }

    fun evaluateIpv6Bytes(bytes: ByteArray): IpPolicyDecision {
        require(bytes.size == 16)
        val normalized = formatIpv6(bytes)

        // Check ::/128 (unspecified) and ::1/128 (loopback)
        val first15Zero = (0 until 15).all { bytes[it].toInt() == 0 }
        if (first15Zero && bytes[15].toInt() == 0) {
            return IpPolicyDecision(false, normalized, "IPv6 unspecified address (::/128).")
        }
        if (first15Zero && bytes[15].toInt() == 1) {
            return IpPolicyDecision(false, normalized, "IPv6 loopback address (::1/128).")
        }

        // Check deprecated IPv4-compatible IPv6 ::/96 (e.g., ::127.0.0.1)
        val first12Zero = (0 until 12).all { bytes[it].toInt() == 0 }
        if (first12Zero) {
            return IpPolicyDecision(false, normalized, "Deprecated IPv4-compatible IPv6 range (::/96).")
        }

        // Check IPv4-mapped IPv6 ::ffff:0:0/96
        val isIpv4Mapped = (0 until 10).all { bytes[it].toInt() == 0 } &&
            (bytes[10].toInt() and 0xFF) == 0xFF &&
            (bytes[11].toInt() and 0xFF) == 0xFF
        if (isIpv4Mapped) {
            val v4 = bytes.copyOfRange(12, 16)
            val v4Decision = evaluateIpv4Bytes(v4)
            return if (!v4Decision.allowed) {
                IpPolicyDecision(
                    allowed = false,
                    normalizedIp = normalized,
                    blockReason = "IPv4-mapped IPv6 targeting blocked range: ${v4Decision.blockReason}"
                )
            } else {
                IpPolicyDecision(allowed = true, normalizedIp = normalized)
            }
        }

        // Check IPv4-translated IPv6 ::ffff:0:0:0/96 (RFC 2765)
        val isIpv4Translated = (0 until 8).all { bytes[it].toInt() == 0 } &&
            (bytes[8].toInt() and 0xFF) == 0xFF &&
            (bytes[9].toInt() and 0xFF) == 0xFF &&
            bytes[10].toInt() == 0 &&
            bytes[11].toInt() == 0
        if (isIpv4Translated) {
            return IpPolicyDecision(false, normalized, "IPv4-translated IPv6 range (::ffff:0:0:0/96).")
        }

        // Check NAT64 well-known prefix 64:ff9b::/96 (RFC 6052; used on IPv6-only cellular networks)
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val b3 = bytes[3].toInt() and 0xFF
        val b4 = bytes[4].toInt() and 0xFF
        val b5 = bytes[5].toInt() and 0xFF

        val isNat64WellKnown = b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B &&
            (4 until 12).all { bytes[it].toInt() == 0 }
        if (isNat64WellKnown) {
            val v4 = bytes.copyOfRange(12, 16)
            val v4Decision = evaluateIpv4Bytes(v4)
            return if (!v4Decision.allowed) {
                IpPolicyDecision(
                    allowed = false,
                    normalizedIp = normalized,
                    blockReason = "NAT64 IPv6 targeting blocked IPv4 range: ${v4Decision.blockReason}"
                )
            } else {
                IpPolicyDecision(allowed = true, normalizedIp = normalized)
            }
        }

        // Check NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B && b4 == 0x00 && b5 == 0x01) {
            return IpPolicyDecision(false, normalized, "NAT64 local-use IPv6 range (64:ff9b:1::/48).")
        }

        // Check Discard-Only prefix 100::/64 (RFC 6666)
        if (b0 == 0x01 && b1 == 0x00 && (2 until 8).all { bytes[it].toInt() == 0 }) {
            return IpPolicyDecision(false, normalized, "IPv6 discard-only range (100::/64).")
        }

        // Positive global-unicast allowlist: ONLY 2000::/3 minus special-purpose/transition/documentation ranges
        val isGlobalUnicastPrefix = (b0 and 0xE0) == 0x20
        val reason = when {
            (b0 and 0xFE) == 0xFC -> "IPv6 unique local private range (fc00::/7)."
            b0 == 0xFE && (b1 and 0xC0) == 0x80 -> "IPv6 link-local range (fe80::/10)."
            b0 == 0xFE && (b1 and 0xC0) == 0xC0 -> "IPv6 deprecated site-local range (fec0::/10)."
            b0 == 0xFF -> "IPv6 multicast range (ff00::/8)."
            !isGlobalUnicastPrefix -> "Non-global or unassigned IPv6 address range (outside 2000::/3)."
            // Special-purpose ranges inside 2000::/3:
            b0 == 0x20 && b1 == 0x01 && (b2 and 0xFE) == 0x00 ->
                "IPv6 IETF special-purpose / Teredo / ORCHID / benchmarking range (2001::/23)."
            b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8 ->
                "IPv6 documentation range (2001:db8::/32)."
            b0 == 0x20 && b1 == 0x02 ->
                "IPv6 6to4 transition range (2002::/16)."
            b0 == 0x3F && b1 == 0xFF && (b2 and 0xF0) == 0x00 ->
                "IPv6 documentation range (3fff::/20)."
            else -> null
        }
        return IpPolicyDecision(allowed = reason == null, normalizedIp = normalized, blockReason = reason)
    }

    internal fun parseFlexibleIpv4Bytes(raw: String): ByteArray? {
        val parts = raw.split('.')
        if (parts.isEmpty() || parts.size > 4) return null
        if (parts.any { it.isEmpty() }) return null

        val parsed = LongArray(parts.size)
        for (i in parts.indices) {
            val part = parts[i]
            val value = parseInetPart(part) ?: return null
            if (value < 0L) return null
            parsed[i] = value
        }

        val full32: Long = when (parsed.size) {
            1 -> {
                if (parsed[0] > 0xFFFFFFFFL) return null
                parsed[0]
            }
            2 -> {
                if (parsed[0] > 0xFFL || parsed[1] > 0xFFFFFFL) return null
                (parsed[0] shl 24) or parsed[1]
            }
            3 -> {
                if (parsed[0] > 0xFFL || parsed[1] > 0xFFL || parsed[2] > 0xFFFFL) return null
                (parsed[0] shl 24) or (parsed[1] shl 16) or parsed[2]
            }
            4 -> {
                if (parsed.any { it > 0xFFL }) return null
                (parsed[0] shl 24) or (parsed[1] shl 16) or (parsed[2] shl 8) or parsed[3]
            }
            else -> return null
        }

        return byteArrayOf(
            ((full32 shr 24) and 0xFFL).toByte(),
            ((full32 shr 16) and 0xFFL).toByte(),
            ((full32 shr 8) and 0xFFL).toByte(),
            (full32 and 0xFFL).toByte()
        )
    }

    private fun parseInetPart(part: String): Long? {
        return when {
            part.startsWith("0x", ignoreCase = true) -> {
                val hex = part.substring(2)
                if (hex.isEmpty() || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) null
                else hex.toLongOrNull(16)
            }
            part.length > 1 && part.startsWith("0") -> {
                if (!part.all { it in '0'..'7' }) null
                else part.toLongOrNull(8)
            }
            else -> {
                if (!part.all { it in '0'..'9' }) null
                else part.toLongOrNull(10)
            }
        }
    }

    internal fun parseIpv6LiteralBytes(raw: String): ByteArray? {
        val cleaned = raw.substringBefore('%') // strip zone ID if present
        if (cleaned.isEmpty()) return null

        // Handle embedded IPv4 suffix (e.g., ::ffff:127.0.0.1 or 64:ff9b::10.0.0.1)
        val lastColon = cleaned.lastIndexOf(':')
        var ipv4Tail: ByteArray? = null
        val v6Part = if (lastColon >= 0 && cleaned.substring(lastColon + 1).contains('.')) {
            ipv4Tail = parseFlexibleIpv4Bytes(cleaned.substring(lastColon + 1)) ?: return null
            val prefix = cleaned.substring(0, lastColon)
            if (prefix.endsWith(":")) "$prefix:" else prefix
        } else {
            cleaned
        }

        val targetGroups = if (ipv4Tail != null) 6 else 8
        val doubleColonParts = v6Part.split("::")
        if (doubleColonParts.size > 2) return null

        val left = if (doubleColonParts[0].isEmpty()) emptyList() else doubleColonParts[0].split(':')
        val right = if (doubleColonParts.size == 2 && doubleColonParts[1].isNotEmpty()) {
            doubleColonParts[1].split(':')
        } else {
            emptyList()
        }

        val groups = IntArray(targetGroups)
        if (doubleColonParts.size == 1) {
            if (left.size != targetGroups) return null
            for (i in 0 until targetGroups) {
                groups[i] = parseHexGroup(left[i]) ?: return null
            }
        } else {
            val missing = targetGroups - (left.size + right.size)
            if (missing < 0) return null
            for (i in left.indices) {
                groups[i] = parseHexGroup(left[i]) ?: return null
            }
            for (i in right.indices) {
                groups[left.size + missing + i] = parseHexGroup(right[i]) ?: return null
            }
        }

        val out = ByteArray(16)
        for (i in 0 until targetGroups) {
            out[i * 2] = ((groups[i] shr 8) and 0xFF).toByte()
            out[i * 2 + 1] = (groups[i] and 0xFF).toByte()
        }
        if (ipv4Tail != null) {
            System.arraycopy(ipv4Tail, 0, out, 12, 4)
        }
        return out
    }

    private fun parseHexGroup(group: String): Int? {
        if (group.isEmpty() || group.length > 4) return null
        if (!group.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
        return group.toIntOrNull(16)
    }

    private fun formatIpv6(bytes: ByteArray): String {
        val parts = (0 until 8).map { idx ->
            val v = ((bytes[idx * 2].toInt() and 0xFF) shl 8) or (bytes[idx * 2 + 1].toInt() and 0xFF)
            v.toString(16)
        }
        return parts.joinToString(":")
    }
}
