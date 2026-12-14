package com.example.sentinel.engine.file

import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

enum class StringEncoding(val label: String) {
    ASCII("ASCII"),
    UTF_8("UTF-8"),
    UTF_16_LE("UTF-16LE")
}

enum class StringQuality(val label: String) {
    HIGH_CONFIDENCE("Readable"),
    LOW_CONFIDENCE("Raw / noisy")
}

data class ExtractedString(
    val value: String,
    val offset: Long,
    val encoding: StringEncoding,
    val byteLength: Int = value.length,
    val quality: StringQuality = StringQuality.HIGH_CONFIDENCE,
    val printableRatio: Double = 1.0,
    val occurrenceCount: Int = 1,
    val truncatedValue: Boolean = false
)

data class StringsExtractionResult(
    val strings: List<ExtractedString>,
    val bytesScanned: Long,
    val totalFileBytes: Long,
    val truncated: Boolean,
    val minLength: Int,
    val maxStringsLimit: Int = StringsExtractor.DEFAULT_MAX_STRINGS,
    val truncatedByStringCap: Boolean = false,
    val truncatedByByteCap: Boolean = false,
    val limitCode: String? = null,
    val ruleVersion: String = StringsExtractor.RULE_VERSION,
    val highConfidenceCount: Int = strings.count { it.quality == StringQuality.HIGH_CONFIDENCE },
    val lowConfidenceCount: Int = strings.count { it.quality == StringQuality.LOW_CONFIDENCE }
)

/**
 * Strict, bounded streaming extractor for ASCII, UTF-8, and even-aligned UTF-16LE strings.
 *
 * Quality & security invariants:
 * - Strictly validates UTF-8 multi-byte codepoint sequences byte-by-byte (rejects overlongs,
 *   UTF-16 surrogates, lone continuation bytes 0x80..0xBF, and invalid lead bytes) instead of
 *   swallowing arbitrary binary/DEFLATE noise and deleting replacement glyphs.
 * - Uses strict even-aligned UTF-16LE decoding with printable-character validation.
 * - Classifies extracted runs into [StringQuality.HIGH_CONFIDENCE] vs [StringQuality.LOW_CONFIDENCE]
 *   so compressed-stream punctuation soup is not presented as trustworthy readable text by default,
 *   while preserving offsets and allowing advanced users to toggle raw/low-confidence items.
 * - Deduplicates identical strings per encoding with accurate [ExtractedString.occurrenceCount]
 *   while retaining the first exact byte offset for Hex inspection.
 * - Reports explicit truncation reason codes ([LIMIT_MAX_STRINGS_REACHED] vs [LIMIT_MAX_BYTES_SCANNED]).
 */
object StringsExtractor {

    const val RULE_VERSION = "strings-strict-v2"
    const val DEFAULT_MIN_LENGTH = 4
    const val MIN_ALLOWED_LENGTH = 4
    const val MAX_ALLOWED_LENGTH = 16
    const val DEFAULT_MAX_STRINGS = 500
    const val HARD_MAX_STRINGS = 2_000
    const val DEFAULT_MAX_BYTES_TO_SCAN = 2L * 1024L * 1024L
    const val MAX_SINGLE_STRING_CHARS = 512

    const val LIMIT_MAX_STRINGS_REACHED = "MAX_STRINGS_REACHED"
    const val LIMIT_MAX_BYTES_SCANNED = "MAX_BYTES_SCANNED"

    fun extract(
        input: InputStream,
        totalFileBytes: Long,
        minLength: Int = DEFAULT_MIN_LENGTH,
        maxStrings: Int = DEFAULT_MAX_STRINGS,
        maxBytesToScan: Long = DEFAULT_MAX_BYTES_TO_SCAN
    ): StringsExtractionResult {
        val safeMinLen = minLength.coerceIn(MIN_ALLOWED_LENGTH, MAX_ALLOWED_LENGTH)
        val safeMaxStrings = maxStrings.coerceIn(1, HARD_MAX_STRINGS)
        val safeMaxBytes = maxBytesToScan.coerceAtLeast(0L)

        val results = ArrayList<ExtractedString>(minOf(safeMaxStrings, 256))
        val indexByKey = HashMap<String, Int>(minOf(safeMaxStrings * 2, 1024))
        var truncatedByStringCap = false
        var bytesScanned = 0L

        // Strict ASCII / UTF-8 streaming state
        val utf8Buf = ByteArray(MAX_SINGLE_STRING_CHARS * 4)
        var utf8BufLen = 0
        var utf8StartOffset = -1L
        var utf8TruncatedRun = false
        var utf8HasMultiByte = false
        val pendingSeq = ByteArray(4)
        var pendingLen = 0
        var pendingExpected = 0
        var pendingStartOffset = -1L

        // Strict even-aligned UTF-16LE streaming state
        val utf16Chars = StringBuilder()
        var utf16StartOffset = -1L
        var utf16LowByte = -1
        var utf16TruncatedRun = false

        fun recordString(
            value: String,
            offset: Long,
            encoding: StringEncoding,
            byteLength: Int,
            truncatedValue: Boolean
        ) {
            val startTrimIdx = value.indexOfFirst { !it.isWhitespace() }
            if (startTrimIdx < 0) return
            val endTrimIdx = value.indexOfLast { !it.isWhitespace() } + 1
            val cleaned = value.substring(startTrimIdx, endTrimIdx)
            if (cleaned.length < safeMinLen) return
            val leadingTrimBytes = when (encoding) {
                StringEncoding.UTF_16_LE -> startTrimIdx.toLong() * 2L
                StringEncoding.ASCII, StringEncoding.UTF_8 ->
                    value.substring(0, startTrimIdx).toByteArray(StandardCharsets.UTF_8).size.toLong()
            }
            val trailingTrimBytes = when (encoding) {
                StringEncoding.UTF_16_LE -> (value.length - endTrimIdx).toLong() * 2L
                StringEncoding.ASCII, StringEncoding.UTF_8 ->
                    value.substring(endTrimIdx).toByteArray(StandardCharsets.UTF_8).size.toLong()
            }
            val adjustedOffset = offset + leadingTrimBytes
            val adjustedByteLen = (byteLength - leadingTrimBytes.toInt() - trailingTrimBytes.toInt())
                .coerceAtLeast(cleaned.length)
            val quality = classifyQuality(cleaned)
            val printableRatio = computePrintableRatio(cleaned)
            val dedupeKey = "${encoding.name}:$cleaned"
            val existingIndex = indexByKey[dedupeKey]
            if (existingIndex != null) {
                val existing = results[existingIndex]
                results[existingIndex] = existing.copy(occurrenceCount = existing.occurrenceCount + 1)
                return
            }
            if (results.size < safeMaxStrings) {
                indexByKey[dedupeKey] = results.size
                results.add(
                    ExtractedString(
                        value = cleaned,
                        offset = adjustedOffset,
                        encoding = encoding,
                        byteLength = adjustedByteLen,
                        quality = quality,
                        printableRatio = printableRatio,
                        occurrenceCount = 1,
                        truncatedValue = truncatedValue
                    )
                )
            } else {
                truncatedByStringCap = true
            }
        }

        fun emitUtf8Run() {
            if (utf8BufLen >= safeMinLen) {
                val decoded = decodeStrictUtf8(utf8Buf, utf8BufLen)
                if (decoded != null && decoded.length >= safeMinLen) {
                    val encoding = if (utf8HasMultiByte) StringEncoding.UTF_8 else StringEncoding.ASCII
                    val finalText = if (decoded.length > MAX_SINGLE_STRING_CHARS) {
                        decoded.substring(0, MAX_SINGLE_STRING_CHARS)
                    } else {
                        decoded
                    }
                    recordString(
                        value = finalText,
                        offset = utf8StartOffset,
                        encoding = encoding,
                        byteLength = utf8BufLen,
                        truncatedValue = utf8TruncatedRun || decoded.length > MAX_SINGLE_STRING_CHARS
                    )
                }
            }
            utf8BufLen = 0
            utf8StartOffset = -1L
            utf8TruncatedRun = false
            utf8HasMultiByte = false
        }

        fun abortPendingAndFlushUtf8() {
            pendingLen = 0
            pendingExpected = 0
            pendingStartOffset = -1L
            if (utf8BufLen > 0) emitUtf8Run()
        }

        fun appendValidBytesToUtf8(bytes: ByteArray, count: Int, startOffset: Long, multiByte: Boolean) {
            if (utf8BufLen == 0) {
                utf8StartOffset = startOffset
            }
            if (multiByte) utf8HasMultiByte = true
            if (utf8BufLen + count <= utf8Buf.size) {
                for (k in 0 until count) {
                    utf8Buf[utf8BufLen++] = bytes[k]
                }
            } else {
                utf8TruncatedRun = true
            }
        }

        fun emitUtf16Run() {
            if (utf16Chars.length >= safeMinLen) {
                val text = utf16Chars.toString()
                recordString(
                    value = text,
                    offset = utf16StartOffset,
                    encoding = StringEncoding.UTF_16_LE,
                    byteLength = text.length * 2,
                    truncatedValue = utf16TruncatedRun
                )
            }
            utf16Chars.setLength(0)
            utf16StartOffset = -1L
            utf16TruncatedRun = false
        }

        val chunk = ByteArray(16 * 1024)
        var stopScan = false
        var consecutiveZeros = 0
        while (bytesScanned < safeMaxBytes && !stopScan) {
            val remaining = (safeMaxBytes - bytesScanned).coerceAtMost(chunk.size.toLong()).toInt()
            val read = input.read(chunk, 0, remaining)
            if (read == -1) break
            if (read == 0) {
                consecutiveZeros++
                if (consecutiveZeros >= 64) break
                continue
            }
            consecutiveZeros = 0

            for (i in 0 until read) {
                val offset = bytesScanned + i
                val b = chunk[i].toInt() and 0xFF

                // 1. Strict ASCII / UTF-8 state machine
                if (pendingExpected > 0) {
                    if (b in 0x80..0xBF) {
                        pendingSeq[pendingLen++] = b.toByte()
                        if (pendingLen == pendingExpected) {
                            val codePoint = decodeValidatedUtf8CodePoint(pendingSeq, pendingLen)
                            if (codePoint != null && isAllowedUnicodeCodePoint(codePoint)) {
                                appendValidBytesToUtf8(pendingSeq, pendingLen, pendingStartOffset, multiByte = true)
                            } else {
                                abortPendingAndFlushUtf8()
                            }
                            pendingLen = 0
                            pendingExpected = 0
                            pendingStartOffset = -1L
                        }
                    } else {
                        // Incomplete/malformed multi-byte sequence — terminate current run cleanly,
                        // then re-evaluate current byte as a fresh start.
                        abortPendingAndFlushUtf8()
                        processFreshUtf8Byte(
                            b = b,
                            offset = offset,
                            onPrintableAscii = {
                                if (utf8BufLen == 0) utf8StartOffset = offset
                                if (utf8BufLen < utf8Buf.size) {
                                    utf8Buf[utf8BufLen++] = b.toByte()
                                } else {
                                    utf8TruncatedRun = true
                                }
                            },
                            onLeadByte = { expected ->
                                pendingSeq[0] = b.toByte()
                                pendingLen = 1
                                pendingExpected = expected
                                pendingStartOffset = offset
                            }
                        )
                    }
                } else {
                    if (!processFreshUtf8Byte(
                            b = b,
                            offset = offset,
                            onPrintableAscii = {
                                if (utf8BufLen == 0) utf8StartOffset = offset
                                if (utf8BufLen < utf8Buf.size) {
                                    utf8Buf[utf8BufLen++] = b.toByte()
                                } else {
                                    utf8TruncatedRun = true
                                }
                            },
                            onLeadByte = { expected ->
                                pendingSeq[0] = b.toByte()
                                pendingLen = 1
                                pendingExpected = expected
                                pendingStartOffset = offset
                            }
                        )
                    ) {
                        if (utf8BufLen > 0) emitUtf8Run()
                    }
                }

                // 2. Strict even-aligned UTF-16LE printable ASCII extraction
                if (offset % 2L == 0L) {
                    utf16LowByte = b
                } else if (utf16LowByte >= 0) {
                    if (b == 0 && isPrintableAscii(utf16LowByte)) {
                        if (utf16Chars.isEmpty()) utf16StartOffset = offset - 1L
                        if (utf16Chars.length < MAX_SINGLE_STRING_CHARS) {
                            utf16Chars.append(utf16LowByte.toChar())
                        } else {
                            utf16TruncatedRun = true
                        }
                    } else {
                        if (utf16Chars.isNotEmpty()) emitUtf16Run()
                    }
                    utf16LowByte = -1
                }

                if (truncatedByStringCap) {
                    bytesScanned = offset + 1L
                    stopScan = true
                    break
                }
            }

            if (!stopScan) {
                bytesScanned += read
            }
        }

        if (!truncatedByStringCap) {
            if (utf8BufLen > 0) emitUtf8Run()
            if (utf16Chars.isNotEmpty()) emitUtf16Run()
        }

        val truncatedByByteCap = !truncatedByStringCap && totalFileBytes > bytesScanned
        val truncated = truncatedByStringCap || truncatedByByteCap
        val limitCode = when {
            truncatedByStringCap -> LIMIT_MAX_STRINGS_REACHED
            truncatedByByteCap -> LIMIT_MAX_BYTES_SCANNED
            else -> null
        }

        val sorted = results.sortedBy { it.offset }
        val highCount = sorted.count { it.quality == StringQuality.HIGH_CONFIDENCE }
        val lowCount = sorted.size - highCount

        return StringsExtractionResult(
            strings = sorted,
            bytesScanned = bytesScanned,
            totalFileBytes = totalFileBytes,
            truncated = truncated,
            minLength = safeMinLen,
            maxStringsLimit = safeMaxStrings,
            truncatedByStringCap = truncatedByStringCap,
            truncatedByByteCap = truncatedByByteCap,
            limitCode = limitCode,
            ruleVersion = RULE_VERSION,
            highConfidenceCount = highCount,
            lowConfidenceCount = lowCount
        )
    }

    private inline fun processFreshUtf8Byte(
        b: Int,
        offset: Long,
        onPrintableAscii: () -> Unit,
        onLeadByte: (expectedLength: Int) -> Unit
    ): Boolean {
        return when {
            isPrintableAscii(b) -> {
                onPrintableAscii()
                true
            }
            b in 0xC2..0xDF -> {
                onLeadByte(2)
                true
            }
            b in 0xE0..0xEF -> {
                onLeadByte(3)
                true
            }
            b in 0xF0..0xF4 -> {
                onLeadByte(4)
                true
            }
            else -> false
        }
    }

    private fun isPrintableAscii(b: Int): Boolean =
        (b in 0x20..0x7E) || b == 0x09

    /**
     * Strictly validates UTF-8 codepoint boundaries (RFC 3629):
     * rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), and codepoints > U+10FFFF.
     */
    private fun decodeValidatedUtf8CodePoint(seq: ByteArray, len: Int): Int? {
        val b0 = seq[0].toInt() and 0xFF
        val b1 = seq[1].toInt() and 0xFF
        return when (len) {
            2 -> {
                if (b0 !in 0xC2..0xDF || b1 !in 0x80..0xBF) return null
                ((b0 and 0x1F) shl 6) or (b1 and 0x3F)
            }
            3 -> {
                val b2 = seq[2].toInt() and 0xFF
                if (b1 !in 0x80..0xBF || b2 !in 0x80..0xBF) return null
                if (b0 == 0xE0 && b1 < 0xA0) return null // overlong
                if (b0 == 0xED && b1 >= 0xA0) return null // UTF-16 surrogate half
                ((b0 and 0x0F) shl 12) or ((b1 and 0x3F) shl 6) or (b2 and 0x3F)
            }
            4 -> {
                val b2 = seq[2].toInt() and 0xFF
                val b3 = seq[3].toInt() and 0xFF
                if (b1 !in 0x80..0xBF || b2 !in 0x80..0xBF || b3 !in 0x80..0xBF) return null
                if (b0 == 0xF0 && b1 < 0x90) return null // overlong
                if (b0 == 0xF4 && b1 > 0x8F) return null // > U+10FFFF
                ((b0 and 0x07) shl 18) or ((b1 and 0x3F) shl 12) or ((b2 and 0x3F) shl 6) or (b3 and 0x3F)
            }
            else -> null
        }
    }

    /**
     * Accepts genuine printable Unicode characters while excluding C1 controls (U+0080..U+009F),
     * private-use areas, replacement char, and non-characters that frequently arise in binary noise.
     */
    private fun isAllowedUnicodeCodePoint(cp: Int): Boolean {
        if (cp < 0xA0 || cp == 0xFFFD) return false
        val type = Character.getType(cp)
        return type != Character.CONTROL.toInt() &&
            type != Character.FORMAT.toInt() &&
            type != Character.PRIVATE_USE.toInt() &&
            type != Character.SURROGATE.toInt() &&
            type != Character.UNASSIGNED.toInt()
    }

    private fun decodeStrictUtf8(bytes: ByteArray, length: Int): String? {
        return try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, 0, length))
                .toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }

    internal fun computePrintableRatio(value: String): Double {
        if (value.isEmpty()) return 0.0
        var printable = 0
        for (ch in value) {
            if (ch == '\t' || (!Character.isISOControl(ch) && ch != '\uFFFD')) {
                printable++
            }
        }
        return printable.toDouble() / value.length.toDouble()
    }

    /**
     * Distinguishes meaningful readable strings (paths, URLs, identifiers, package names, prose)
     * from random compressed-stream punctuation soup (e.g. "K-*j53JK)Lq/JLI", "fÿ0f7,SH").
     */
    internal fun classifyQuality(value: String): StringQuality {
        if (value.isEmpty()) return StringQuality.LOW_CONFIDENCE

        // Strong positive indicators: URLs, Android/ZIP paths, domain/package identifiers
        if (value.contains("://") ||
            value.startsWith("META-INF/") ||
            value.startsWith("res/") ||
            value.startsWith("lib/") ||
            value.endsWith(".xml") ||
            value.endsWith(".dex") ||
            value.endsWith(".so") ||
            value.endsWith(".arsc")
        ) {
            return StringQuality.HIGH_CONFIDENCE
        }

        var alnum = 0
        var letters = 0
        var commonPunct = 0
        var rareSymbols = 0
        var nonAsciiLetters = 0
        var nonAsciiSymbols = 0
        var longestLetterRun = 0
        var currentLetterRun = 0
        var longestAlnumRun = 0
        var currentAlnumRun = 0

        for (ch in value) {
            when {
                ch.isLetter() -> {
                    letters++
                    alnum++
                    if (ch.code > 0x7F) nonAsciiLetters++
                    currentLetterRun++
                    currentAlnumRun++
                    if (currentLetterRun > longestLetterRun) longestLetterRun = currentLetterRun
                    if (currentAlnumRun > longestAlnumRun) longestAlnumRun = currentAlnumRun
                }
                ch.isDigit() -> {
                    alnum++
                    currentLetterRun = 0
                    currentAlnumRun++
                    if (currentAlnumRun > longestAlnumRun) longestAlnumRun = currentAlnumRun
                }
                ch == ' ' || ch == '.' || ch == '/' || ch == '_' || ch == '-' || ch == ':' || ch == ',' || ch == '=' -> {
                    commonPunct++
                    currentLetterRun = 0
                    currentAlnumRun = 0
                }
                ch.code > 0x7F -> {
                    nonAsciiSymbols++
                    currentLetterRun = 0
                    currentAlnumRun = 0
                }
                else -> {
                    rareSymbols++
                    currentLetterRun = 0
                    currentAlnumRun = 0
                }
            }
        }

        val len = value.length
        val alnumRatio = alnum.toDouble() / len.toDouble()
        val rareRatio = (rareSymbols + nonAsciiSymbols).toDouble() / len.toDouble()

        // Short random binary fragments (4-7 chars) with rare punctuation/symbols are almost always DEFLATE noise
        if (len <= 7 && (rareSymbols >= 1 || nonAsciiSymbols >= 1 || longestAlnumRun < 3)) {
            return StringQuality.LOW_CONFIDENCE
        }

        // Mixed ASCII + stray single Latin-1/extended diacritic inside punctuation soup (e.g. "fÿ0f7,SH")
        if (nonAsciiLetters in 1..2 && rareSymbols >= 1 && longestLetterRun < 4) {
            return StringQuality.LOW_CONFIDENCE
        }

        // Reject symbol-heavy noise runs
        if (rareRatio > 0.18 || alnumRatio < 0.55) {
            return StringQuality.LOW_CONFIDENCE
        }

        // Require at least one plausible word/identifier/number run
        if (longestLetterRun < 3 && longestAlnumRun < 4) {
            return StringQuality.LOW_CONFIDENCE
        }

        // All-identical character runs (e.g. "AAAA" or "0000") are low-signal padding
        if (value.all { it == value[0] }) {
            return StringQuality.LOW_CONFIDENCE
        }

        return StringQuality.HIGH_CONFIDENCE
    }
}
