package com.example.sentinel.engine.file

import com.example.sentinel.engine.common.ResourceBudget
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

data class StreamHashResult(
    val totalBytes: Long,
    val sha256: String,
    val sha1: String,
    val md5: String,
    val headerBytes: ByteArray,
    val copyIoNanos: Long = 0L,
    val sha256Nanos: Long = 0L,
    val sha1Nanos: Long = 0L,
    val md5Nanos: Long = 0L
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is StreamHashResult) return false
        return totalBytes == other.totalBytes &&
            sha256 == other.sha256 &&
            sha1 == other.sha1 &&
            md5 == other.md5 &&
            headerBytes.contentEquals(other.headerBytes)
    }

    override fun hashCode(): Int {
        var result = totalBytes.hashCode()
        result = 31 * result + sha256.hashCode()
        result = 31 * result + sha1.hashCode()
        result = 31 * result + md5.hashCode()
        result = 31 * result + headerBytes.contentHashCode()
        return result
    }
}

class ImportSizeLimitExceededException(
    val limitBytes: Long,
    val observedBytes: Long
) : Exception("File exceeded maximum allowed import size of $limitBytes bytes (observed > $observedBytes bytes)")

class StreamCancelledException : Exception("File stream processing was cancelled")

/**
 * Single-pass bounded streaming hasher & optional quarantine copier.
 * Computes SHA-256, SHA-1, and MD5 simultaneously while capturing the first headerProbeBytes
 * for magic-byte identification without re-reading the file.
 */
object StreamingHasher {

    private const val MAX_CONSECUTIVE_ZERO_READS = 64
    const val RECOMMENDED_PROGRESS_BYTES_DELTA = 64L * 1024L
    const val RECOMMENDED_PROGRESS_INTERVAL_NANOS = 75_000_000L

    fun copyAndHash(
        input: InputStream,
        output: OutputStream?,
        budget: ResourceBudget = ResourceBudget(),
        checkCancelled: () -> Unit = {},
        onProgress: (bytesRead: Long) -> Unit = {},
        progressMinBytesDelta: Long = 0L,
        progressMinIntervalNanos: Long = 0L
    ): StreamHashResult {
        val sha256 = MessageDigest.getInstance("SHA-256")
        val sha1 = MessageDigest.getInstance("SHA-1")
        val md5 = MessageDigest.getInstance("MD5")

        val buffer = ByteArray(budget.streamingBufferBytes)
        val headerCapture = ByteArray(budget.headerProbeBytes)
        var headerLength = 0
        var totalBytes = 0L
        var copyIoNanos = 0L
        var sha256Nanos = 0L
        var sha1Nanos = 0L
        var md5Nanos = 0L
        var consecutiveZeroReads = 0
        var lastProgressBytes = 0L
        var lastProgressNanos = System.nanoTime()

        while (true) {
            checkCancelled()
            val readStart = System.nanoTime()
            val read = input.read(buffer)
            copyIoNanos += (System.nanoTime() - readStart).coerceAtLeast(0L)
            if (read == -1) break
            if (read == 0) {
                consecutiveZeroReads++
                if (consecutiveZeroReads >= MAX_CONSECUTIVE_ZERO_READS) {
                    throw java.io.IOException("Input stream stalled after $MAX_CONSECUTIVE_ZERO_READS consecutive zero-byte reads.")
                }
                continue
            }
            consecutiveZeroReads = 0

            val readLong = read.toLong()
            if (readLong > budget.maxImportBytes - totalBytes) {
                val observed = if (totalBytes > Long.MAX_VALUE - readLong) Long.MAX_VALUE else totalBytes + readLong
                throw ImportSizeLimitExceededException(
                    limitBytes = budget.maxImportBytes,
                    observedBytes = observed
                )
            }
            val nextTotal = totalBytes + readLong

            if (output != null) {
                val writeStart = System.nanoTime()
                output.write(buffer, 0, read)
                copyIoNanos += (System.nanoTime() - writeStart).coerceAtLeast(0L)
            }

            val s256Start = System.nanoTime()
            sha256.update(buffer, 0, read)
            sha256Nanos += (System.nanoTime() - s256Start).coerceAtLeast(0L)

            val s1Start = System.nanoTime()
            sha1.update(buffer, 0, read)
            sha1Nanos += (System.nanoTime() - s1Start).coerceAtLeast(0L)

            val md5Start = System.nanoTime()
            md5.update(buffer, 0, read)
            md5Nanos += (System.nanoTime() - md5Start).coerceAtLeast(0L)

            if (headerLength < headerCapture.size) {
                val toCopy = minOf(read, headerCapture.size - headerLength)
                System.arraycopy(buffer, 0, headerCapture, headerLength, toCopy)
                headerLength += toCopy
            }

            totalBytes = nextTotal
            val shouldEmit = if (progressMinBytesDelta <= 0L && progressMinIntervalNanos <= 0L) {
                true
            } else {
                val nowNanos = System.nanoTime()
                (progressMinBytesDelta > 0L && totalBytes - lastProgressBytes >= progressMinBytesDelta) ||
                    (progressMinIntervalNanos > 0L && (nowNanos - lastProgressNanos) >= progressMinIntervalNanos)
            }
            if (shouldEmit) {
                onProgress(totalBytes)
                lastProgressBytes = totalBytes
                lastProgressNanos = System.nanoTime()
            }
        }

        if (totalBytes > lastProgressBytes) {
            onProgress(totalBytes)
        }

        if (output != null) {
            val flushStart = System.nanoTime()
            output.flush()
            copyIoNanos += (System.nanoTime() - flushStart).coerceAtLeast(0L)
        }

        val s256Final = System.nanoTime()
        val sha256Hex = sha256.digest().toLowerHex()
        sha256Nanos += (System.nanoTime() - s256Final).coerceAtLeast(0L)

        val s1Final = System.nanoTime()
        val sha1Hex = sha1.digest().toLowerHex()
        sha1Nanos += (System.nanoTime() - s1Final).coerceAtLeast(0L)

        val md5Final = System.nanoTime()
        val md5Hex = md5.digest().toLowerHex()
        md5Nanos += (System.nanoTime() - md5Final).coerceAtLeast(0L)

        return StreamHashResult(
            totalBytes = totalBytes,
            sha256 = sha256Hex,
            sha1 = sha1Hex,
            md5 = md5Hex,
            headerBytes = headerCapture.copyOf(headerLength),
            copyIoNanos = copyIoNanos,
            sha256Nanos = sha256Nanos,
            sha1Nanos = sha1Nanos,
            md5Nanos = md5Nanos
        )
    }

    fun ByteArray.toLowerHex(): String {
        val hexChars = "0123456789abcdef"
        val out = CharArray(size * 2)
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            out[i * 2] = hexChars[v ushr 4]
            out[i * 2 + 1] = hexChars[v and 0x0F]
        }
        return String(out)
    }
}
