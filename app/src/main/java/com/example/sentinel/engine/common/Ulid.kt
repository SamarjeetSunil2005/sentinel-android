package com.example.sentinel.engine.common

import java.security.SecureRandom

/**
 * Pure Kotlin Crockford Base32 ULID generator (26-char lexicographically sortable IDs).
 * Zero Android dependencies.
 */
object Ulid {
    private const val ENCODING = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private val random = SecureRandom()

    fun generate(timestampMs: Long = System.currentTimeMillis()): String {
        val chars = CharArray(26)
        var time = timestampMs
        for (i in 9 downTo 0) {
            chars[i] = ENCODING[(time and 0x1FL).toInt()]
            time = time ushr 5
        }
        val entropy = ByteArray(10)
        random.nextBytes(entropy)
        var bitBuffer = 0
        var bitsInBuffer = 0
        var outIdx = 10
        for (byte in entropy) {
            bitBuffer = (bitBuffer shl 8) or (byte.toInt() and 0xFF)
            bitsInBuffer += 8
            while (bitsInBuffer >= 5 && outIdx < 26) {
                bitsInBuffer -= 5
                chars[outIdx++] = ENCODING[(bitBuffer ushr bitsInBuffer) and 0x1F]
            }
        }
        return String(chars)
    }
}
