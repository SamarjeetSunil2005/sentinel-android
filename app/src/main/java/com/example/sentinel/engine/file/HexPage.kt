package com.example.sentinel.engine.file

data class HexLine(
    val offset: Long,
    val offsetHex: String,
    val hexColumns: String,
    val asciiPreview: String
)

data class HexPage(
    val offset: Long,
    val pageSize: Int,
    val totalFileSizeBytes: Long,
    val bytesRead: Int,
    val lines: List<HexLine>
) {
    val hasPreviousPage: Boolean get() = offset > 0L
    val hasNextPage: Boolean
        get() {
            val safeOffset = offset.coerceAtLeast(0L)
            val safeTotal = totalFileSizeBytes.coerceAtLeast(0L)
            return safeOffset < safeTotal && bytesRead.toLong() < (safeTotal - safeOffset)
        }
    val nextOffset: Long
        get() {
            val safeOffset = offset.coerceAtLeast(0L)
            val safePage = pageSize.coerceAtLeast(1).toLong()
            val maxOffset = (totalFileSizeBytes - 1L).coerceAtLeast(0L)
            return if (safeOffset > Long.MAX_VALUE - safePage) {
                maxOffset
            } else {
                (safeOffset + safePage).coerceAtMost(maxOffset)
            }
        }
    val previousOffset: Long get() = (offset - pageSize.coerceAtLeast(1).toLong()).coerceAtLeast(0L)
}

/**
 * Formats a bounded byte slice into standard 8-byte-per-row (mobile-friendly) hex + ASCII rows.
 */
object HexFormatter {

    const val DEFAULT_PAGE_SIZE = 256
    const val BYTES_PER_ROW = 8

    fun formatPage(
        offset: Long,
        totalFileSizeBytes: Long,
        bytes: ByteArray,
        pageSize: Int = DEFAULT_PAGE_SIZE
    ): HexPage {
        val safeOffset = offset.coerceAtLeast(0L)
        val safeTotal = totalFileSizeBytes.coerceAtLeast(0L)
        val safePageSize = pageSize.coerceAtLeast(1)
        val lines = ArrayList<HexLine>((bytes.size + BYTES_PER_ROW - 1) / BYTES_PER_ROW)
        var cursor = 0
        while (cursor < bytes.size) {
            val end = minOf(cursor + BYTES_PER_ROW, bytes.size)
            val rowOffset = safeOffset + cursor
            val hexBuilder = StringBuilder(BYTES_PER_ROW * 3)
            val asciiBuilder = StringBuilder(BYTES_PER_ROW)
            for (i in cursor until end) {
                val unsigned = bytes[i].toInt() and 0xFF
                if (i > cursor) hexBuilder.append(' ')
                hexBuilder.append("%02X".format(unsigned))
                asciiBuilder.append(if (unsigned in 0x20..0x7E) unsigned.toChar() else '.')
            }
            // Pad short trailing line so ASCII column stays aligned
            val missing = BYTES_PER_ROW - (end - cursor)
            repeat(missing) {
                hexBuilder.append("   ")
            }
            lines.add(
                HexLine(
                    offset = rowOffset,
                    offsetHex = "%08X".format(rowOffset),
                    hexColumns = hexBuilder.toString(),
                    asciiPreview = asciiBuilder.toString()
                )
            )
            cursor = end
        }

        return HexPage(
            offset = safeOffset,
            pageSize = safePageSize,
            totalFileSizeBytes = safeTotal,
            bytesRead = bytes.size,
            lines = lines
        )
    }
}
