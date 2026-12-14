package com.example.sentinel.engine.file

import java.io.InputStream
import kotlin.math.ln

data class EntropyBlock(
    val blockIndex: Int,
    val startOffset: Long,
    val length: Long,
    val entropyBits: Double
)

data class ByteClassProfile(
    val printableAsciiBytes: Long = 0L,
    val whitespaceBytes: Long = 0L,
    val nullBytes: Long = 0L,
    val binaryControlBytes: Long = 0L
) {
    val totalBytes: Long
        get() = printableAsciiBytes + whitespaceBytes + nullBytes + binaryControlBytes
}

data class EntropyAnalysisResult(
    val overallEntropyBits: Double,
    val blocks: List<EntropyBlock>,
    val bytesScanned: Long,
    val totalFileBytes: Long,
    val truncated: Boolean,
    val isCompressedFormatExempt: Boolean,
    val summaryLabel: String,
    val plainExplanation: String,
    val byteClassProfile: ByteClassProfile = ByteClassProfile(),
    val windowSizeBytes: Long = 0L,
    val minBlockEntropyBits: Double? = null,
    val maxBlockEntropyBits: Double? = null,
    val averageBlockEntropyBits: Double? = null
)

/**
 * Bounded streaming Shannon entropy analyzer (whole-file + block-level distribution).
 *
 * Security & scientific guardrails:
 * - Computes Shannon entropy H = -sum(p * log2(p)) in [0.0, 8.0] bits per byte.
 * - Exempts naturally compressed or encrypted container formats (ZIP, APK, PNG, JPEG, PDF, etc.).
 * - High entropy ALONE never implies malware; it is strictly a structural characteristic indicator.
 */
object EntropyAnalyzer {

    const val DEFAULT_MAX_BYTES_TO_SCAN = 4L * 1024L * 1024L
    const val MAX_BLOCKS = 64

    val COMPRESSED_EXEMPT_TYPES: Set<FileType> = setOf(
        FileType.APK_ARCHIVE,
        FileType.ZIP,
        FileType.PNG,
        FileType.JPEG,
        FileType.WEBP,
        FileType.GIF,
        FileType.PDF,
        FileType.GZIP,
        FileType.SEVEN_Z,
        FileType.RAR,
        FileType.MP3,
        FileType.MP4
    )

    fun analyze(
        input: InputStream,
        totalFileBytes: Long,
        detectedType: FileType,
        maxBytesToScan: Long = DEFAULT_MAX_BYTES_TO_SCAN
    ): EntropyAnalysisResult {
        val isExempt = detectedType in COMPRESSED_EXEMPT_TYPES
        if (totalFileBytes <= 0L) {
            return EntropyAnalysisResult(
                overallEntropyBits = 0.0,
                blocks = emptyList(),
                bytesScanned = 0L,
                totalFileBytes = 0L,
                truncated = false,
                isCompressedFormatExempt = isExempt,
                summaryLabel = "Empty file (0.00 bits/byte)",
                plainExplanation = "This file contains no bytes, so entropy cannot indicate structure."
            )
        }

        val scanTarget = minOf(totalFileBytes, maxBytesToScan.coerceAtLeast(1L))
        val blockCount = when {
            scanTarget < 256L -> 1
            else -> minOf(MAX_BLOCKS, ((scanTarget + 255L) / 256L).toInt()).coerceAtLeast(1)
        }
        val blockSize = ((scanTarget + blockCount - 1L) / blockCount).coerceAtLeast(1L)

        val overallCounts = LongArray(256)
        val blockCounts = Array(blockCount) { LongArray(256) }
        val blockLengths = LongArray(blockCount)

        val buffer = ByteArray(16 * 1024)
        var bytesScanned = 0L
        var consecutiveZeros = 0

        while (bytesScanned < scanTarget) {
            val toRead = minOf(buffer.size.toLong(), scanTarget - bytesScanned).toInt()
            val read = input.read(buffer, 0, toRead)
            if (read == -1) break
            if (read == 0) {
                consecutiveZeros++
                if (consecutiveZeros >= 64) break
                continue
            }
            consecutiveZeros = 0

            for (i in 0 until read) {
                val b = buffer[i].toInt() and 0xFF
                overallCounts[b]++
                val pos = bytesScanned + i
                val bIdx = ((pos / blockSize).toInt()).coerceIn(0, blockCount - 1)
                blockCounts[bIdx][b]++
                blockLengths[bIdx]++
            }
            bytesScanned += read
        }

        val overallEntropy = shannonEntropy(overallCounts, bytesScanned)
        val blocks = buildList {
            for (idx in 0 until blockCount) {
                val len = blockLengths[idx]
                if (len > 0L) {
                    add(
                        EntropyBlock(
                            blockIndex = idx,
                            startOffset = idx * blockSize,
                            length = len,
                            entropyBits = shannonEntropy(blockCounts[idx], len)
                        )
                    )
                }
            }
        }

        val (summaryLabel, plainExplanation) = buildExplanation(
            entropy = overallEntropy,
            detectedType = detectedType,
            isExempt = isExempt
        )

        var printableAscii = 0L
        var whitespace = 0L
        val nulls = overallCounts[0]
        var binaryControl = 0L
        for (b in 1..255) {
            val count = overallCounts[b]
            if (count == 0L) continue
            when {
                b == 9 || b == 10 || b == 13 || b == 32 -> whitespace += count
                b in 33..126 -> printableAscii += count
                else -> binaryControl += count
            }
        }

        val minBlockEntropy = blocks.minOfOrNull { it.entropyBits }
        val maxBlockEntropy = blocks.maxOfOrNull { it.entropyBits }
        val avgBlockEntropy = if (blocks.isNotEmpty()) {
            blocks.sumOf { it.entropyBits } / blocks.size.toDouble()
        } else {
            null
        }

        return EntropyAnalysisResult(
            overallEntropyBits = overallEntropy,
            blocks = blocks,
            bytesScanned = bytesScanned,
            totalFileBytes = totalFileBytes,
            truncated = totalFileBytes > bytesScanned,
            isCompressedFormatExempt = isExempt,
            summaryLabel = summaryLabel,
            plainExplanation = plainExplanation,
            byteClassProfile = ByteClassProfile(
                printableAsciiBytes = printableAscii,
                whitespaceBytes = whitespace,
                nullBytes = nulls,
                binaryControlBytes = binaryControl
            ),
            windowSizeBytes = blockSize,
            minBlockEntropyBits = minBlockEntropy,
            maxBlockEntropyBits = maxBlockEntropy,
            averageBlockEntropyBits = avgBlockEntropy
        )
    }

    internal fun shannonEntropy(counts: LongArray, totalBytes: Long): Double {
        if (totalBytes <= 0L) return 0.0
        val invTotal = 1.0 / totalBytes.toDouble()
        val invLn2 = 1.0 / ln(2.0)
        var entropy = 0.0
        for (c in counts) {
            if (c > 0L) {
                val p = c.toDouble() * invTotal
                entropy -= p * (ln(p) * invLn2)
            }
        }
        return entropy.coerceIn(0.0, 8.0)
    }

    private fun buildExplanation(
        entropy: Double,
        detectedType: FileType,
        isExempt: Boolean
    ): Pair<String, String> {
        val formatted = "%.2f".format(entropy)
        return when {
            isExempt && entropy >= 7.0 -> {
                "Normal for compressed format ($formatted / 8.00)" to
                    "High entropy is expected for ${detectedType.displayName} because its data is naturally compressed. High entropy alone never indicates malware."
            }
            entropy >= 7.2 -> {
                "High randomness ($formatted / 8.00)" to
                    "This file's bytes look densely packed, compressed, or encrypted. High entropy alone is not proof of malware—many legitimate installers, media files, and encrypted backups look similar."
            }
            entropy >= 4.5 -> {
                "Moderate structure ($formatted / 8.00)" to
                    "Typical of structured text, source code, documents, or standard compiled code with readable sections."
            }
            else -> {
                "Low randomness ($formatted / 8.00)" to
                    "Highly repetitive or plain-text data with predictable byte patterns."
            }
        }
    }
}
