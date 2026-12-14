package com.example.sentinel.engine.network

import java.net.IDN
import java.text.Normalizer

enum class DnsParseError {
    PACKET_TOO_SHORT_OR_LARGE,
    UNSUPPORTED_IP_VERSION,
    INVALID_IPV4_HEADER,
    IPV4_FRAGMENTED,
    INVALID_IPV4_TOTAL_LENGTH,
    INVALID_IPV6_PAYLOAD_LENGTH,
    NON_UDP_PROTOCOL,
    NON_DNS_PORT,
    INVALID_UDP_LENGTH,
    INVALID_DNS_BOUNDS,
    UNSUPPORTED_QDCOUNT,
    MALFORMED_QNAME,
    COMPRESSION_LOOP,
    TRUNCATED_QUESTION
}

sealed class DnsParseResult {
    data class Success(val info: DnsPacketInfo) : DnsParseResult()
    data class Failure(val error: DnsParseError) : DnsParseResult()
}

/**
 * Pure-Kotlin bounded IPv4/IPv6 + UDP + DNS (RFC 1035) packet parser and synthetic
 * NXDOMAIN response builder.
 *
 * Designed for hostile/untrusted packet inputs:
 * - Zero allocations proportional to untrusted header fields.
 * - Strict overflow-safe bounds checking on every read.
 * - Rejects IPv4 fragmented packets, malformed IPv4/IPv6 header lengths, and qdCount != 1.
 * - Compression pointer cycle detection (visited offsets + max jump budget) so
 *   malicious DNS compression loops terminate safely.
 */
object DnsPacketParser {

    private const val IP_PROTO_UDP = 17
    private const val IP_PROTO_IPV6_HOP_BY_HOP = 0
    private const val DNS_PORT = 53
    private const val MAX_PACKET_BYTES = 4096
    private const val MAX_DNS_NAME_LENGTH = 253
    private const val MAX_COMPRESSION_JUMPS = 16

    /**
     * Parses a raw IPv4 or IPv6 packet containing a UDP datagram to/from port 53
     * and extracts the DNS header and question record.
     */
    fun parseIpUdpDnsPacket(packet: ByteArray): DnsPacketInfo? =
        (parseIpUdpDnsPacketDetailed(packet) as? DnsParseResult.Success)?.info

    fun parseIpUdpDnsPacketDetailed(packet: ByteArray): DnsParseResult {
        if (packet.size < 28 || packet.size > MAX_PACKET_BYTES) {
            return DnsParseResult.Failure(DnsParseError.PACKET_TOO_SHORT_OR_LARGE)
        }

        val version = (packet[0].toInt() ushr 4) and 0x0F
        val udpOffset: Int
        val protocol: Int
        val effectivePacketLimit: Int

        when (version) {
            4 -> {
                val ihlBytes = (packet[0].toInt() and 0x0F) * 4
                if (ihlBytes < 20 || ihlBytes > packet.size - 8) {
                    return DnsParseResult.Failure(DnsParseError.INVALID_IPV4_HEADER)
                }
                // Reject fragmented IPv4 packets (MF flag 0x2000 or non-zero fragment offset 0x1FFF)
                val flagsAndFragOffset = readU16(packet, 6)
                if ((flagsAndFragOffset and 0x3FFF) != 0) {
                    return DnsParseResult.Failure(DnsParseError.IPV4_FRAGMENTED)
                }
                val totalLength = readU16(packet, 2)
                if (totalLength != 0) {
                    if (totalLength < ihlBytes + 8 || totalLength > packet.size) {
                        return DnsParseResult.Failure(DnsParseError.INVALID_IPV4_TOTAL_LENGTH)
                    }
                    effectivePacketLimit = totalLength
                } else {
                    effectivePacketLimit = packet.size
                }
                protocol = packet[9].toInt() and 0xFF
                udpOffset = ihlBytes
            }
            6 -> {
                if (packet.size < 40 + 8) {
                    return DnsParseResult.Failure(DnsParseError.PACKET_TOO_SHORT_OR_LARGE)
                }
                val payloadLength = readU16(packet, 4)
                protocol = packet[6].toInt() and 0xFF
                if (payloadLength == 0 && protocol == IP_PROTO_IPV6_HOP_BY_HOP) {
                    // Reject IPv6 jumbograms (RFC 2675) and extension header chains
                    return DnsParseResult.Failure(DnsParseError.INVALID_IPV6_PAYLOAD_LENGTH)
                }
                if (payloadLength != 0) {
                    if (payloadLength < 8 || payloadLength > packet.size - 40) {
                        return DnsParseResult.Failure(DnsParseError.INVALID_IPV6_PAYLOAD_LENGTH)
                    }
                    effectivePacketLimit = 40 + payloadLength
                } else {
                    effectivePacketLimit = packet.size
                }
                udpOffset = 40
            }
            else -> return DnsParseResult.Failure(DnsParseError.UNSUPPORTED_IP_VERSION)
        }

        if (protocol != IP_PROTO_UDP) {
            return DnsParseResult.Failure(DnsParseError.NON_UDP_PROTOCOL)
        }

        val srcPort = readU16(packet, udpOffset)
        val dstPort = readU16(packet, udpOffset + 2)
        if (srcPort != DNS_PORT && dstPort != DNS_PORT) {
            return DnsParseResult.Failure(DnsParseError.NON_DNS_PORT)
        }

        val udpLength = readU16(packet, udpOffset + 4)
        if (udpLength < 8 || udpLength > effectivePacketLimit - udpOffset) {
            return DnsParseResult.Failure(DnsParseError.INVALID_UDP_LENGTH)
        }

        val dnsOffset = udpOffset + 8
        val dnsLength = udpLength - 8
        return parseDnsPayloadDetailed(packet, dnsOffset, dnsLength, ipVersion = version)
    }

    /**
     * Parses a standalone DNS wire-format message (starting at [offset] for [length] bytes).
     */
    fun parseDnsPayload(
        buffer: ByteArray,
        offset: Int = 0,
        length: Int = buffer.size - offset,
        ipVersion: Int = 0
    ): DnsPacketInfo? = (parseDnsPayloadDetailed(buffer, offset, length, ipVersion) as? DnsParseResult.Success)?.info

    fun parseDnsPayloadDetailed(
        buffer: ByteArray,
        offset: Int = 0,
        length: Int = buffer.size - offset,
        ipVersion: Int = 0
    ): DnsParseResult {
        // Overflow-safe bounds check
        if (offset < 0 || length < 12 || offset > buffer.size || length > buffer.size - offset) {
            return DnsParseResult.Failure(DnsParseError.INVALID_DNS_BOUNDS)
        }
        val dnsEnd = offset + length

        val txId = readU16(buffer, offset)
        val flags = readU16(buffer, offset + 2)
        val isResponse = (flags and 0x8000) != 0
        val rcode = flags and 0x000F
        val qdCount = readU16(buffer, offset + 4)
        if (qdCount != 1) {
            return DnsParseResult.Failure(DnsParseError.UNSUPPORTED_QDCOUNT)
        }

        val decoded = decodeDomainName(
            buffer = buffer,
            dnsStart = offset,
            dnsEnd = dnsEnd,
            startPos = offset + 12
        )
        val nameResult = when (decoded) {
            is NameDecodeResult.Ok -> decoded.decoded
            is NameDecodeResult.Fail -> return DnsParseResult.Failure(decoded.error)
        }

        val qtypeOffset = nameResult.nextPos
        if (qtypeOffset > dnsEnd - 4) {
            return DnsParseResult.Failure(DnsParseError.TRUNCATED_QUESTION)
        }

        val qtype = readU16(buffer, qtypeOffset)
        val questionEndOffset = (qtypeOffset + 4) - offset

        return DnsParseResult.Success(
            DnsPacketInfo(
                ipVersion = ipVersion,
                transactionId = txId,
                isResponse = isResponse,
                qname = nameResult.name.lowercase(),
                qtype = qtype,
                rcode = rcode,
                questionEndOffset = questionEndOffset
            )
        )
    }

    /**
     * Builds a minimal, RFC 1035 compliant NXDOMAIN response matching [queryPayload]'s
     * transaction ID and question section (QR=1, AA=1, RD echoed, RA=1, RCODE=3).
     * Returns null if [queryPayload] is not a valid standard DNS query (opcode == 0, qdCount == 1).
     */
    fun buildSyntheticNxdomainResponse(queryPayload: ByteArray): ByteArray? {
        val parsed = parseDnsPayload(queryPayload) ?: return null
        if (parsed.isResponse) return null
        if (parsed.questionEndOffset < 12 || parsed.questionEndOffset > queryPayload.size) return null

        val queryFlags = readU16(queryPayload, 2)
        val opcode = (queryFlags ushr 11) and 0x0F
        if (opcode != 0) return null // Reject non-standard opcodes (IQUERY/STATUS/UPDATE/etc.)

        val out = ByteArray(parsed.questionEndOffset)
        // Copy transaction ID and question section cleanly
        out[0] = queryPayload[0]
        out[1] = queryPayload[1]

        val rdBit = queryFlags and 0x0100
        // QR=1 (0x8000), AA=1 (0x0400), RD copied, RA=1 (0x0080), RCODE=3 NXDOMAIN (0x0003)
        val respFlags = 0x8483 or rdBit
        out[2] = ((respFlags ushr 8) and 0xFF).toByte()
        out[3] = (respFlags and 0xFF).toByte()

        // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        out[4] = 0
        out[5] = 1
        out[6] = 0
        out[7] = 0
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = 0

        System.arraycopy(queryPayload, 12, out, 12, parsed.questionEndOffset - 12)
        return out
    }

    /**
     * Builds a minimal valid RFC 1035 DNS A-record query payload for local policy simulation/testing.
     */
    fun buildSimpleQueryPayload(domain: String, transactionId: Int = 0x4242, qtype: Int = 1): ByteArray? {
        val norm = normalizeDomain(domain) ?: return null
        val labels = norm.split('.')
        val qnameBytes = mutableListOf<Byte>()
        for (label in labels) {
            if (label.isEmpty() || label.length > 63) return null
            qnameBytes.add(label.length.toByte())
            label.forEach { qnameBytes.add(it.code.toByte()) }
        }
        qnameBytes.add(0)

        val out = ByteArray(12 + qnameBytes.size + 4)
        out[0] = ((transactionId ushr 8) and 0xFF).toByte()
        out[1] = (transactionId and 0xFF).toByte()
        // Standard query with RD=1
        out[2] = 0x01
        out[3] = 0x00
        // QDCOUNT = 1
        out[5] = 0x01
        for (i in qnameBytes.indices) {
            out[12 + i] = qnameBytes[i]
        }
        val qEnd = 12 + qnameBytes.size
        out[qEnd] = ((qtype ushr 8) and 0xFF).toByte()
        out[qEnd + 1] = (qtype and 0xFF).toByte()
        // QCLASS = IN (1)
        out[qEnd + 2] = 0x00
        out[qEnd + 3] = 0x01
        return out
    }

    /**
     * Validates and normalizes a domain name (strips whitespace, scheme if pasted, trailing dot,
     * converts Unicode IDN labels to Punycode ASCII).
     */
    fun normalizeDomain(raw: String): String? {
        val preCleaned = Normalizer.normalize(raw.trim(), Normalizer.Form.NFC)
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .substringBefore(':')
            .replace('\u3002', '.')
            .replace('\uFF0E', '.')
            .replace('\uFF61', '.')
            .trimEnd('.')

        if (preCleaned.isEmpty()) return null
        val cleaned = try {
            IDN.toASCII(preCleaned, IDN.ALLOW_UNASSIGNED).lowercase()
        } catch (_: IllegalArgumentException) {
            return null
        }

        if (cleaned.isEmpty() || cleaned.length > MAX_DNS_NAME_LENGTH || !cleaned.contains('.')) {
            return null
        }
        val labels = cleaned.split('.')
        if (labels.size < 2) return null
        for (label in labels) {
            if (label.isEmpty() || label.length > 63) return null
            if (label.startsWith('-') || label.endsWith('-')) return null
            if (!label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }) return null
        }
        return cleaned
    }

    private data class DecodedName(val name: String, val nextPos: Int)

    private sealed class NameDecodeResult {
        data class Ok(val decoded: DecodedName) : NameDecodeResult()
        data class Fail(val error: DnsParseError) : NameDecodeResult()
    }

    private fun decodeDomainName(
        buffer: ByteArray,
        dnsStart: Int,
        dnsEnd: Int,
        startPos: Int
    ): NameDecodeResult {
        val labels = mutableListOf<String>()
        var pos = startPos
        var endPosAfterName = -1
        var jumps = 0
        val visited = HashSet<Int>()
        var totalLen = 0

        while (pos < dnsEnd) {
            if (!visited.add(pos)) {
                return NameDecodeResult.Fail(DnsParseError.COMPRESSION_LOOP)
            }
            val lenByte = buffer[pos].toInt() and 0xFF
            when {
                lenByte == 0 -> {
                    if (endPosAfterName == -1) {
                        endPosAfterName = pos + 1
                    }
                    break
                }
                (lenByte and 0xC0) == 0xC0 -> {
                    // RFC 1035 compression pointer
                    if (pos + 1 >= dnsEnd) return NameDecodeResult.Fail(DnsParseError.MALFORMED_QNAME)
                    if (jumps >= MAX_COMPRESSION_JUMPS) return NameDecodeResult.Fail(DnsParseError.COMPRESSION_LOOP)
                    val ptr = ((lenByte and 0x3F) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
                    val target = dnsStart + ptr
                    if (target < dnsStart || target >= dnsEnd) return NameDecodeResult.Fail(DnsParseError.MALFORMED_QNAME)
                    if (endPosAfterName == -1) {
                        endPosAfterName = pos + 2
                    }
                    pos = target
                    jumps++
                }
                (lenByte and 0xC0) != 0 -> {
                    return NameDecodeResult.Fail(DnsParseError.MALFORMED_QNAME)
                }
                else -> {
                    val labelLen = lenByte
                    if (labelLen > dnsEnd - pos - 1) return NameDecodeResult.Fail(DnsParseError.MALFORMED_QNAME)
                    totalLen += labelLen + if (labels.isEmpty()) 0 else 1
                    if (totalLen > MAX_DNS_NAME_LENGTH) return NameDecodeResult.Fail(DnsParseError.MALFORMED_QNAME)
                    val sb = StringBuilder(labelLen)
                    for (i in 0 until labelLen) {
                        val b = buffer[pos + 1 + i].toInt() and 0xFF
                        if (b < 0x20 || b > 0x7E) return NameDecodeResult.Fail(DnsParseError.MALFORMED_QNAME)
                        sb.append(b.toChar())
                    }
                    labels.add(sb.toString())
                    pos += 1 + labelLen
                }
            }
        }

        if (labels.isEmpty() || endPosAfterName == -1) {
            return NameDecodeResult.Fail(DnsParseError.MALFORMED_QNAME)
        }
        return NameDecodeResult.Ok(DecodedName(name = labels.joinToString("."), nextPos = endPosAfterName))
    }

    private fun readU16(bytes: ByteArray, offset: Int): Int {
        return ((bytes[offset].toInt() and 0xFF) shl 8) or (bytes[offset + 1].toInt() and 0xFF)
    }
}
