package com.example.sentinel.engine.file

/**
 * Single byte-range bucket for the FileSleuth "Where readable strings occur" density strip (V3).
 */
data class StringDensityBucket(
    val index: Int,
    val startOffsetBytes: Long,
    val endOffsetExclusiveBytes: Long,
    val stringCount: Int,
    val highConfidenceCount: Int,
    val lowConfidenceCount: Int,
    val alignedHexOffset: Long
) {
    fun containsOffset(offset: Long): Boolean =
        offset >= startOffsetBytes && offset < endOffsetExclusiveBytes
}

/**
 * Spatial distribution of extracted printable string start offsets across the scanned prefix of a file.
 *
 * Strictly reconciles `buckets.sumOf { it.stringCount } == includedStringCount` and explicitly
 * discards any out-of-range offsets without distorting bucket sums.
 */
data class StringDensityProfile(
    val bytesScanned: Long,
    val totalFileBytes: Long,
    val bucketCount: Int,
    val buckets: List<StringDensityBucket>,
    val includedStringCount: Int,
    val discardedOutOfRangeCount: Int,
    val maxBucketCount: Int,
    val truncatedByStringCap: Boolean,
    val truncatedByByteCap: Boolean
)

/**
 * Pure-Kotlin calculator partitioning extracted string start offsets into uniform byte-range
 * buckets across [StringsExtractionResult.bytesScanned].
 */
object StringDensityCalculator {
    const val DEFAULT_BUCKET_COUNT = 32

    fun calculate(
        result: StringsExtractionResult,
        includeLowConfidence: Boolean,
        bucketCount: Int = DEFAULT_BUCKET_COUNT
    ): StringDensityProfile {
        val scanned = result.bytesScanned
        if (scanned <= 0L) {
            return StringDensityProfile(
                bytesScanned = 0L,
                totalFileBytes = result.totalFileBytes,
                bucketCount = 0,
                buckets = emptyList(),
                includedStringCount = 0,
                discardedOutOfRangeCount = 0,
                maxBucketCount = 0,
                truncatedByStringCap = result.truncatedByStringCap,
                truncatedByByteCap = result.truncatedByByteCap
            )
        }

        val effectiveBuckets = minOf(
            bucketCount.coerceAtLeast(1),
            scanned.coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
        ).coerceAtLeast(1)

        val starts = LongArray(effectiveBuckets) { idx ->
            (idx.toLong() * scanned) / effectiveBuckets.toLong()
        }
        val ends = LongArray(effectiveBuckets) { idx ->
            if (idx == effectiveBuckets - 1) {
                scanned
            } else {
                ((idx + 1).toLong() * scanned) / effectiveBuckets.toLong()
            }
        }

        val totals = IntArray(effectiveBuckets)
        val highCounts = IntArray(effectiveBuckets)
        val lowCounts = IntArray(effectiveBuckets)

        var included = 0
        var discarded = 0

        for (item in result.strings) {
            if (!includeLowConfidence && item.quality != StringQuality.HIGH_CONFIDENCE) {
                continue
            }
            val off = item.offset
            if (off < 0L || off >= scanned) {
                discarded++
                continue
            }
            var idx = ((off * effectiveBuckets.toLong()) / scanned)
                .toInt()
                .coerceIn(0, effectiveBuckets - 1)
            while (idx > 0 && off < starts[idx]) {
                idx--
            }
            while (idx < effectiveBuckets - 1 && off >= ends[idx]) {
                idx++
            }
            totals[idx]++
            if (item.quality == StringQuality.HIGH_CONFIDENCE) {
                highCounts[idx]++
            } else {
                lowCounts[idx]++
            }
            included++
        }

        val buckets = List(effectiveBuckets) { idx ->
            val start = starts[idx]
            val end = ends[idx]
            StringDensityBucket(
                index = idx,
                startOffsetBytes = start,
                endOffsetExclusiveBytes = end,
                stringCount = totals[idx],
                highConfidenceCount = highCounts[idx],
                lowConfidenceCount = lowCounts[idx],
                alignedHexOffset = (start / 16L) * 16L
            )
        }

        val maxCount = totals.maxOrNull() ?: 0

        return StringDensityProfile(
            bytesScanned = scanned,
            totalFileBytes = result.totalFileBytes,
            bucketCount = effectiveBuckets,
            buckets = buckets,
            includedStringCount = included,
            discardedOutOfRangeCount = discarded,
            maxBucketCount = maxCount,
            truncatedByStringCap = result.truncatedByStringCap,
            truncatedByByteCap = result.truncatedByByteCap
        )
    }
}
