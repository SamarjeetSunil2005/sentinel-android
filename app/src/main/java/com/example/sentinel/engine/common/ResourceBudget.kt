package com.example.sentinel.engine.common

import com.example.sentinel.engine.model.LimitKind

/**
 * Explicit bounded resource budget per Audit H-08 & D-043.
 * Initial default import cap is 50 MiB, hard cap is 100 MiB, streaming buffer <= 1 MiB.
 */
data class ResourceBudget(
    val maxImportBytes: Long = DEFAULT_IMPORT_CAP_BYTES,
    val streamingBufferBytes: Int = DEFAULT_STREAM_BUFFER_BYTES,
    val headerProbeBytes: Int = DEFAULT_HEADER_PROBE_BYTES,
    val maxWallMs: Long = DEFAULT_WALL_CLOCK_MS
) {
    init {
        require(maxImportBytes in 1L..HARD_IMPORT_CAP_BYTES) {
            "maxImportBytes ($maxImportBytes) must be between 1 and $HARD_IMPORT_CAP_BYTES"
        }
        require(streamingBufferBytes in 1024..MAX_STREAM_BUFFER_BYTES) {
            "streamingBufferBytes ($streamingBufferBytes) must be between 1024 and $MAX_STREAM_BUFFER_BYTES"
        }
        require(headerProbeBytes in 64..MAX_HEADER_PROBE_BYTES) {
            "headerProbeBytes ($headerProbeBytes) must be between 64 and $MAX_HEADER_PROBE_BYTES"
        }
    }

    companion object {
        const val ONE_MIB: Long = 1024L * 1024L
        const val DEFAULT_IMPORT_CAP_MIB: Int = 50
        const val HARD_IMPORT_CAP_MIB: Int = 100
        const val MIN_IMPORT_CAP_MIB: Int = 10

        const val DEFAULT_IMPORT_CAP_BYTES: Long = DEFAULT_IMPORT_CAP_MIB * ONE_MIB
        const val HARD_IMPORT_CAP_BYTES: Long = HARD_IMPORT_CAP_MIB * ONE_MIB
        const val DEFAULT_STREAM_BUFFER_BYTES: Int = 64 * 1024
        const val MAX_STREAM_BUFFER_BYTES: Int = 1024 * 1024
        const val DEFAULT_HEADER_PROBE_BYTES: Int = 8 * 1024
        const val MAX_HEADER_PROBE_BYTES: Int = 64 * 1024
        const val DEFAULT_WALL_CLOCK_MS: Long = 60_000L

        fun forImportCapMiB(capMiB: Int): ResourceBudget {
            val clamped = capMiB.coerceIn(MIN_IMPORT_CAP_MIB, HARD_IMPORT_CAP_MIB)
            return ResourceBudget(maxImportBytes = clamped * ONE_MIB)
        }
    }
}

data class LimitHit(
    val kind: LimitKind,
    val limit: Long,
    val observed: Long,
    val stage: String
)
