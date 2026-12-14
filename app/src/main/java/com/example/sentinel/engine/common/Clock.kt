package com.example.sentinel.engine.common

interface SentinelClock {
    fun nowUtcMs(): Long
    fun monotonicNanos(): Long = System.nanoTime()
}

class SystemSentinelClock : SentinelClock {
    override fun nowUtcMs(): Long = System.currentTimeMillis()
    override fun monotonicNanos(): Long = System.nanoTime()
}
