package com.example.sentinel.engine.url

/**
 * Pure-Kotlin duplicate-payload throttle for continuous camera QR frames.
 * Prevents identical consecutive camera frames from firing repeated callbacks
 * within [cooldownMs], while immediately accepting distinct payloads.
 */
class QrScanThrottle(
    private val cooldownMs: Long = DEFAULT_COOLDOWN_MS
) {
    private var lastPayload: String? = null
    private var lastAcceptedAtMs: Long = Long.MIN_VALUE

    @Synchronized
    fun shouldAccept(rawPayload: String, nowMs: Long): Boolean {
        val normalized = rawPayload.trim()
        if (normalized.isEmpty()) return false
        val isDuplicate = normalized == lastPayload &&
            lastAcceptedAtMs != Long.MIN_VALUE &&
            (nowMs - lastAcceptedAtMs) < cooldownMs
        if (isDuplicate) return false
        lastPayload = normalized
        lastAcceptedAtMs = nowMs
        return true
    }

    @Synchronized
    fun reset() {
        lastPayload = null
        lastAcceptedAtMs = Long.MIN_VALUE
    }

    companion object {
        const val DEFAULT_COOLDOWN_MS = 1_500L
    }
}
