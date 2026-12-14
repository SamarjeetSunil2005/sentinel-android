package com.example.sentinel.engine.network

/**
 * Pure-Kotlin IPv4/IPv6 + UDP + DNS packet parser and response frame builder for
 * NetWatch's local split-DNS TUN interface.
 *
 * Strictly zero android.* imports; designed for hostile/untrusted TUN frames.
 */
data class ParsedIpUdpDnsPacket(
    val ipVersion: Int,
    val srcIpBytes: ByteArray,
    val dstIpBytes: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val dnsPayload: ByteArray,
    val dnsInfo: DnsPacketInfo
)

sealed class IpUdpDnsParseResult {
    data class ValidDnsQuery(val packet: ParsedIpUdpDnsPacket) : IpUdpDnsParseResult()
    data class UnsupportedTcpDns(val ipVersion: Int, val srcPort: Int, val dstPort: Int) : IpUdpDnsParseResult()
    data class Ignored(val reason: String) : IpUdpDnsParseResult()
}

object IpUdpDnsCodec {
    private const val IP_PROTO_TCP = 6
    private const val IP_PROTO_UDP = 17
    private const val DNS_PORT = 53
    private const val MAX_PACKET_BYTES = 4096

    /**
     * Parses a raw IPv4 or IPv6 packet read from the TUN interface.
     * Classifies TCP port 53 explicitly as [IpUdpDnsParseResult.UnsupportedTcpDns],
     * ignores non-DNS or response packets, and returns [IpUdpDnsParseResult.ValidDnsQuery]
     * for valid single-question UDP DNS queries.
     */
    fun parseTunPacket(packet: ByteArray, length: Int = packet.size): IpUdpDnsParseResult {
        if (length < 28 || length > packet.size || length > MAX_PACKET_BYTES) {
            return IpUdpDnsParseResult.Ignored("PACKET_BOUNDS")
        }
        val slice = if (length == packet.size) packet else packet.copyOf(length)
        val version = (slice[0].toInt() ushr 4) and 0x0F

        val srcIp: ByteArray
        val dstIp: ByteArray
        val protocol: Int
        val l4Offset: Int
        val effectiveLimit: Int

        when (version) {
            4 -> {
                val ihlBytes = (slice[0].toInt() and 0x0F) * 4
                if (ihlBytes < 20 || ihlBytes > slice.size - 8) {
                    return IpUdpDnsParseResult.Ignored("INVALID_IPV4_HEADER")
                }
                val flagsAndFrag = readU16(slice, 6)
                if ((flagsAndFrag and 0x3FFF) != 0) {
                    return IpUdpDnsParseResult.Ignored("IPV4_FRAGMENTED")
                }
                val totalLength = readU16(slice, 2)
                effectiveLimit = if (totalLength != 0) {
                    if (totalLength < ihlBytes + 8 || totalLength > slice.size) {
                        return IpUdpDnsParseResult.Ignored("INVALID_IPV4_TOTAL_LENGTH")
                    }
                    totalLength
                } else {
                    slice.size
                }
                protocol = slice[9].toInt() and 0xFF
                srcIp = slice.copyOfRange(12, 16)
                dstIp = slice.copyOfRange(16, 20)
                l4Offset = ihlBytes
            }
            6 -> {
                if (slice.size < 48) {
                    return IpUdpDnsParseResult.Ignored("IPV6_TOO_SHORT")
                }
                val payloadLength = readU16(slice, 4)
                protocol = slice[6].toInt() and 0xFF
                effectiveLimit = if (payloadLength != 0) {
                    if (payloadLength < 8 || payloadLength > slice.size - 40) {
                        return IpUdpDnsParseResult.Ignored("INVALID_IPV6_PAYLOAD_LENGTH")
                    }
                    40 + payloadLength
                } else {
                    slice.size
                }
                srcIp = slice.copyOfRange(8, 24)
                dstIp = slice.copyOfRange(24, 40)
                l4Offset = 40
            }
            else -> return IpUdpDnsParseResult.Ignored("UNSUPPORTED_IP_VERSION")
        }

        if (l4Offset + 8 > effectiveLimit) {
            return IpUdpDnsParseResult.Ignored("TRUNCATED_L4")
        }
        val srcPort = readU16(slice, l4Offset)
        val dstPort = readU16(slice, l4Offset + 2)

        if (protocol == IP_PROTO_TCP) {
            return if (dstPort == DNS_PORT || srcPort == DNS_PORT) {
                IpUdpDnsParseResult.UnsupportedTcpDns(version, srcPort, dstPort)
            } else {
                IpUdpDnsParseResult.Ignored("NON_DNS_TCP")
            }
        }
        if (protocol != IP_PROTO_UDP) {
            return IpUdpDnsParseResult.Ignored("NON_UDP_PROTOCOL")
        }
        if (dstPort != DNS_PORT) {
            return IpUdpDnsParseResult.Ignored("NON_DNS_UDP_PORT")
        }

        val udpLength = readU16(slice, l4Offset + 4)
        if (udpLength < 8 || udpLength > effectiveLimit - l4Offset) {
            return IpUdpDnsParseResult.Ignored("INVALID_UDP_LENGTH")
        }

        val dnsOffset = l4Offset + 8
        val dnsLength = udpLength - 8
        val parsedDns = when (val result = DnsPacketParser.parseDnsPayloadDetailed(slice, dnsOffset, dnsLength, version)) {
            is DnsParseResult.Success -> result.info
            is DnsParseResult.Failure -> return IpUdpDnsParseResult.Ignored(result.error.name)
        }
        if (parsedDns.isResponse) {
            return IpUdpDnsParseResult.Ignored("DNS_RESPONSE_ON_REQUEST_PATH")
        }

        val dnsPayload = slice.copyOfRange(dnsOffset, dnsOffset + dnsLength)
        return IpUdpDnsParseResult.ValidDnsQuery(
            ParsedIpUdpDnsPacket(
                ipVersion = version,
                srcIpBytes = srcIp,
                dstIpBytes = dstIp,
                srcPort = srcPort,
                dstPort = dstPort,
                dnsPayload = dnsPayload,
                dnsInfo = parsedDns
            )
        )
    }

    /**
     * Wraps [dnsResponsePayload] into a valid IPv4/UDP or IPv6/UDP response frame addressed
     * back to the original requester (swapping src/dst IP and port from [request]).
     */
    fun buildResponseFrame(
        request: ParsedIpUdpDnsPacket,
        dnsResponsePayload: ByteArray
    ): ByteArray? {
        if (dnsResponsePayload.size < 12 || dnsResponsePayload.size > 4000) return null
        return when (request.ipVersion) {
            4 -> buildIpv4UdpFrame(
                srcIp = request.dstIpBytes,
                dstIp = request.srcIpBytes,
                srcPort = request.dstPort,
                dstPort = request.srcPort,
                payload = dnsResponsePayload
            )
            6 -> buildIpv6UdpFrame(
                srcIp = request.dstIpBytes,
                dstIp = request.srcIpBytes,
                srcPort = request.dstPort,
                dstPort = request.srcPort,
                payload = dnsResponsePayload
            )
            else -> null
        }
    }

    /**
     * Builds an IPv4 + UDP frame with valid RFC 791 IPv4 header checksum and RFC 768 UDP checksum.
     */
    fun buildIpv4UdpFrame(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray? {
        if (srcIp.size != 4 || dstIp.size != 4) return null
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        if (totalLength > 65535) return null

        val out = ByteArray(totalLength)
        out[0] = 0x45 // Version=4, IHL=5 (20 bytes)
        out[1] = 0x00 // DSCP/ECN
        writeU16(out, 2, totalLength)
        writeU16(out, 4, 0x0000) // Identification
        writeU16(out, 6, 0x4000) // Don't Fragment
        out[8] = 64.toByte() // TTL
        out[9] = IP_PROTO_UDP.toByte()
        // Header checksum at [10..11] filled below
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)

        val ipChecksum = computeIpv4HeaderChecksum(out, 0, 20)
        writeU16(out, 10, ipChecksum)

        // UDP header at offset 20
        writeU16(out, 20, srcPort)
        writeU16(out, 22, dstPort)
        writeU16(out, 24, udpLength)
        writeU16(out, 26, 0) // checksum placeholder
        System.arraycopy(payload, 0, out, 28, payload.size)

        val udpChecksum = computeIpv4UdpChecksum(srcIp, dstIp, out, 20, udpLength)
        writeU16(out, 26, udpChecksum)
        return out
    }

    /**
     * Builds an IPv6 + UDP frame with mandatory RFC 8200 UDP checksum.
     */
    fun buildIpv6UdpFrame(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray? {
        if (srcIp.size != 16 || dstIp.size != 16) return null
        val udpLength = 8 + payload.size
        val totalLength = 40 + udpLength
        if (udpLength > 65535) return null

        val out = ByteArray(totalLength)
        out[0] = 0x60 // Version=6
        writeU16(out, 4, udpLength)
        out[6] = IP_PROTO_UDP.toByte() // Next Header
        out[7] = 64.toByte() // Hop Limit
        System.arraycopy(srcIp, 0, out, 8, 16)
        System.arraycopy(dstIp, 0, out, 24, 16)

        writeU16(out, 40, srcPort)
        writeU16(out, 42, dstPort)
        writeU16(out, 44, udpLength)
        writeU16(out, 46, 0)
        System.arraycopy(payload, 0, out, 48, payload.size)

        val udpChecksum = computeIpv6UdpChecksum(srcIp, dstIp, out, 40, udpLength)
        writeU16(out, 46, udpChecksum)
        return out
    }

    /**
     * Builds a synthetic RFC 1035 SERVFAIL (RCODE=2) response matching [queryPayload]'s
     * transaction ID and question so apps fail cleanly instead of hanging when upstream fails.
     */
    fun buildSyntheticServfailResponse(queryPayload: ByteArray): ByteArray? {
        val parsed = DnsPacketParser.parseDnsPayload(queryPayload) ?: return null
        if (parsed.isResponse) return null
        if (parsed.questionEndOffset < 12 || parsed.questionEndOffset > queryPayload.size) return null

        val queryFlags = readU16(queryPayload, 2)
        val out = ByteArray(parsed.questionEndOffset)
        out[0] = queryPayload[0]
        out[1] = queryPayload[1]
        val rdBit = queryFlags and 0x0100
        // QR=1 (0x8000), RD echoed, RA=1 (0x0080), RCODE=2 SERVFAIL (0x0002)
        val respFlags = 0x8082 or rdBit
        writeU16(out, 2, respFlags)
        writeU16(out, 4, 1) // QDCOUNT = 1
        System.arraycopy(queryPayload, 12, out, 12, parsed.questionEndOffset - 12)
        return out
    }

    /**
     * Returns a copy of [dnsPayload] with its 16-bit transaction ID replaced by [transactionId].
     */
    fun patchTransactionId(dnsPayload: ByteArray, transactionId: Int): ByteArray {
        val copy = dnsPayload.copyOf()
        if (copy.size >= 2) {
            copy[0] = ((transactionId ushr 8) and 0xFF).toByte()
            copy[1] = (transactionId and 0xFF).toByte()
        }
        return copy
    }

    /**
     * Extracts the minimum positive TTL (in seconds) across answer records of an RFC 1035 response,
     * or null if no answer records can be parsed safely.
     */
    fun extractMinAnswerTtlSeconds(responsePayload: ByteArray): Long? {
        val parsed = DnsPacketParser.parseDnsPayload(responsePayload) ?: return null
        if (!parsed.isResponse || parsed.rcode != 0) return null
        val anCount = readU16(responsePayload, 6)
        if (anCount <= 0 || anCount > 64) return null

        var pos = parsed.questionEndOffset
        var minTtl: Long? = null
        for (i in 0 until anCount) {
            val nextPos = skipDomainName(responsePayload, pos) ?: return minTtl
            if (nextPos + 10 > responsePayload.size) return minTtl
            val ttl = ((responsePayload[nextPos + 4].toLong() and 0xFF) shl 24) or
                ((responsePayload[nextPos + 5].toLong() and 0xFF) shl 16) or
                ((responsePayload[nextPos + 6].toLong() and 0xFF) shl 8) or
                (responsePayload[nextPos + 7].toLong() and 0xFF)
            val rdLength = readU16(responsePayload, nextPos + 8)
            val recordEnd = nextPos + 10 + rdLength
            if (recordEnd > responsePayload.size) return minTtl
            if (ttl > 0L) {
                minTtl = if (minTtl == null) ttl else minOf(minTtl, ttl)
            }
            pos = recordEnd
        }
        return minTtl
    }

    fun computeIpv4HeaderChecksum(buf: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i < end) {
            val word = if (i + 1 < end) readU16(buf, i) else ((buf[i].toInt() and 0xFF) shl 8)
            sum += word
            i += 2
        }
        return foldOnesComplement(sum)
    }

    fun computeIpv4UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        var sum = 0L
        sum += readU16(srcIp, 0) + readU16(srcIp, 2)
        sum += readU16(dstIp, 0) + readU16(dstIp, 2)
        sum += IP_PROTO_UDP
        sum += udpLength
        sum += sumWords(udpSegment, udpOffset, udpLength)
        val result = foldOnesComplement(sum)
        return if (result == 0) 0xFFFF else result
    }

    fun computeIpv6UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        udpOffset: Int,
        udpLength: Int
    ): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += readU16(srcIp, i)
            sum += readU16(dstIp, i)
        }
        sum += (udpLength ushr 16) and 0xFFFF
        sum += udpLength and 0xFFFF
        sum += IP_PROTO_UDP
        sum += sumWords(udpSegment, udpOffset, udpLength)
        val result = foldOnesComplement(sum)
        return if (result == 0) 0xFFFF else result
    }

    private fun sumWords(buf: ByteArray, offset: Int, length: Int): Long {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i < end) {
            val word = if (i + 1 < end) readU16(buf, i) else ((buf[i].toInt() and 0xFF) shl 8)
            sum += word
            i += 2
        }
        return sum
    }

    private fun foldOnesComplement(initial: Long): Int {
        var sum = initial
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun skipDomainName(buf: ByteArray, startPos: Int): Int? {
        var pos = startPos
        var steps = 0
        while (pos < buf.size && steps < 128) {
            val len = buf[pos].toInt() and 0xFF
            when {
                len == 0 -> return pos + 1
                (len and 0xC0) == 0xC0 -> return if (pos + 1 < buf.size) pos + 2 else null
                (len and 0xC0) != 0 -> return null
                else -> {
                    pos += 1 + len
                    if (pos > buf.size) return null
                }
            }
            steps++
        }
        return null
    }

    private fun readU16(bytes: ByteArray, offset: Int): Int =
        ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)

    private fun writeU16(bytes: ByteArray, offset: Int, value: Int) {
        bytes[offset] = ((value ushr 8) and 0xFF).toByte()
        bytes[offset + 1] = (value and 0xFF).toByte()
    }
}
