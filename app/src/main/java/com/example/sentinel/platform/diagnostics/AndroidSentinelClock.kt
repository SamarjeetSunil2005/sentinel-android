package com.example.sentinel.platform.diagnostics

import android.os.SystemClock
import com.example.sentinel.engine.common.SentinelClock

/**
 * Android clock providing UTC wall-clock time for chronology and Android's monotonic
 * [SystemClock.elapsedRealtimeNanos] for accurate, jump-free stage duration measurements.
 */
class AndroidSentinelClock : SentinelClock {
    override fun nowUtcMs(): Long = System.currentTimeMillis()
    override fun monotonicNanos(): Long = SystemClock.elapsedRealtimeNanos()
}
