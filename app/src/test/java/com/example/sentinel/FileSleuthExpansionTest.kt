package com.example.sentinel

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.engine.file.EntropyAnalyzer
import com.example.sentinel.engine.file.ExtractedIocType
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.HexFormatter
import com.example.sentinel.engine.file.IocExtractor
import com.example.sentinel.engine.file.StringEncoding
import com.example.sentinel.engine.file.StringsExtractor
import com.example.sentinel.platform.files.SafSampleQuarantineStore
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class FileSleuthExpansionTest {

    @Test
    fun stringsExtractor_extractsAsciiUtf8Utf16LeAndEnforcesLimits() {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x00, 0x01, 0x02, 0x03))
        out.write("HelloSentinel".toByteArray(Charsets.US_ASCII))
        out.write(byteArrayOf(0x00, 0x00))
        // Align to even offset before UTF-16LE string
        if (out.size() % 2 != 0) out.write(0x00)
        out.write("WideToken".toByteArray(Charsets.UTF_16LE))
        out.write(byteArrayOf(0x00, 0x00))
        out.write("ab".toByteArray(Charsets.US_ASCII)) // too short for minLength=4
        out.write(byteArrayOf(0x00))
        out.write("CaféAlert".toByteArray(Charsets.UTF_8))

        val payload = out.toByteArray()
        val result = StringsExtractor.extract(
            input = ByteArrayInputStream(payload),
            totalFileBytes = payload.size.toLong(),
            minLength = 4,
            maxStrings = 50
        )

        assertTrue(result.strings.any { it.value == "HelloSentinel" && it.encoding == StringEncoding.ASCII })
        assertTrue(result.strings.any { it.value == "WideToken" && it.encoding == StringEncoding.UTF_16_LE })
        assertTrue(result.strings.any { it.value == "CaféAlert" && it.encoding == StringEncoding.UTF_8 })
        assertFalse(result.strings.any { it.value == "ab" })

        // Verify strict string count cap triggers truncated flag
        val capped = StringsExtractor.extract(
            input = ByteArrayInputStream(payload),
            totalFileBytes = payload.size.toLong(),
            minLength = 4,
            maxStrings = 1
        )
        assertEquals(1, capped.strings.size)
        assertTrue(capped.truncated)
    }

    @Test
    fun entropyAnalyzer_computesAccurateShannonBoundsAndExemptsCompressedFormats() {
        val allZeros = ByteArray(1024) { 0 }
        val zeroResult = EntropyAnalyzer.analyze(
            input = ByteArrayInputStream(allZeros),
            totalFileBytes = allZeros.size.toLong(),
            detectedType = FileType.UNKNOWN_BINARY
        )
        assertEquals(0.0, zeroResult.overallEntropyBits, 0.001)
        assertFalse(zeroResult.isCompressedFormatExempt)

        val uniform = ByteArray(4096) { (it % 256).toByte() }
        val uniformResult = EntropyAnalyzer.analyze(
            input = ByteArrayInputStream(uniform),
            totalFileBytes = uniform.size.toLong(),
            detectedType = FileType.UNKNOWN_BINARY
        )
        assertEquals(8.0, uniformResult.overallEntropyBits, 0.001)
        assertTrue(uniformResult.blocks.isNotEmpty())
        assertTrue(uniformResult.plainExplanation.contains("not proof of malware", ignoreCase = true))

        val zipExempt = EntropyAnalyzer.analyze(
            input = ByteArrayInputStream(uniform),
            totalFileBytes = uniform.size.toLong(),
            detectedType = FileType.ZIP
        )
        assertTrue(zipExempt.isCompressedFormatExempt)
        assertTrue(zipExempt.summaryLabel.contains("Normal for compressed format"))

        val emptyResult = EntropyAnalyzer.analyze(
            input = ByteArrayInputStream(ByteArray(0)),
            totalFileBytes = 0L,
            detectedType = FileType.EMPTY
        )
        assertEquals(0.0, emptyResult.overallEntropyBits, 0.001)
        assertTrue(emptyResult.blocks.isEmpty())
    }

    @Test
    fun iocExtractor_extractsValidIndicatorsAndSuppressesBinaryNoise() {
        val sampleText = """
            Visit https://login-alert.example.com/verify?id=42 for details.
            Backup host: telemetry.example.org and IP 203.0.113.45 and 2001:db8:85a3::8a2e:370:7334
            Version v1.2.3.4 should be ignored and icon_home.png or com.android.widget should be ignored.
            SHA256: 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
            Noise hash: 0000000000000000000000000000000000000000000000000000000000000000
            Timestamp: 12:34:56
        """.trimIndent()

        val extractedStrings = StringsExtractor.extract(
            input = ByteArrayInputStream(sampleText.toByteArray()),
            totalFileBytes = sampleText.length.toLong(),
            minLength = 4
        ).strings

        val iocResult = IocExtractor.extract(extractedStrings)
        val iocs = iocResult.iocs

        assertTrue(iocs.any { it.type == ExtractedIocType.URL && it.value == "https://login-alert.example.com/verify?id=42" })
        assertTrue(iocs.any { it.type == ExtractedIocType.DOMAIN && it.normalizedValue == "telemetry.example.org" })
        assertTrue(iocs.any { it.type == ExtractedIocType.IPV4 && it.normalizedValue == "203.0.113.45" })
        assertTrue(iocs.any { it.type == ExtractedIocType.IPV6 && it.normalizedValue.contains("2001:db8:85a3") })
        assertTrue(iocs.any { it.type == ExtractedIocType.SHA256 && it.normalizedValue == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" })

        assertFalse("Version v1.2.3.4 must not be flagged as IPv4", iocs.any { it.normalizedValue == "1.2.3.4" })
        assertFalse("Asset filename icon_home.png must not be flagged as domain", iocs.any { it.normalizedValue == "icon_home.png" })
        assertFalse("Java package com.android.widget must not be flagged as domain", iocs.any { it.normalizedValue == "com.android.widget" })
        assertFalse("All-zero hex string must not be flagged as hash", iocs.any { it.normalizedValue == "0".repeat(64) })
        assertFalse("Clock timestamp must not be flagged as IPv6", iocs.any { it.normalizedValue == "12:34:56" })
    }

    @Test
    fun quarantineStore_paginatesHexReadsAndBlocksPathTraversal() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val rootDir = File(context.cacheDir, "test_hex_quarantine_${System.nanoTime()}").apply { mkdirs() }
        try {
            val sampleFile = File(rootDir, "sample01")
            val content = ByteArray(600) { idx -> (idx % 256).toByte() }
            sampleFile.writeBytes(content)

            val store = SafSampleQuarantineStore(context, rootDir)

            val page0 = store.readHexPage("sample01", offset = 0L, pageSize = HexFormatter.DEFAULT_PAGE_SIZE)
            assertTrue(page0 is Outcome.Success)
            val p0 = (page0 as Outcome.Success).value
            assertEquals(0L, p0.offset)
            assertEquals(256, p0.bytesRead)
            assertFalse(p0.hasPreviousPage)
            assertTrue(p0.hasNextPage)
            assertEquals("00000000", p0.lines.first().offsetHex)
            assertTrue(p0.lines.first().hexColumns.startsWith("00 01 02 03 04 05 06 07"))

            val page2 = store.readHexPage("sample01", offset = 512L, pageSize = HexFormatter.DEFAULT_PAGE_SIZE)
            assertTrue(page2 is Outcome.Success)
            val p2 = (page2 as Outcome.Success).value
            assertEquals(512L, p2.offset)
            assertEquals(88, p2.bytesRead) // 600 - 512
            assertTrue(p2.hasPreviousPage)
            assertFalse(p2.hasNextPage)

            val traversal = store.readHexPage("../escape", offset = 0L)
            assertTrue(traversal is Outcome.Failure)
        } finally {
            rootDir.deleteRecursively()
        }
    }

    @Test
    fun stringsExtractor_adjustsOffsetWhenLeadingWhitespaceIsTrimmedAndHandlesZeroReads() {
        val raw = byteArrayOf(0x00, 0x00) + "   SentinelToken  ".toByteArray(Charsets.US_ASCII) + byteArrayOf(0x00)
        // Stream that returns 0 once before delivering bytes (non-blocking read simulation)
        val intermittentStream = object : java.io.InputStream() {
            private var idx = 0
            private var emittedZero = false
            override fun read(): Int = if (idx < raw.size) raw[idx++].toInt() and 0xFF else -1
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                if (idx >= raw.size) return -1
                if (!emittedZero) {
                    emittedZero = true
                    return 0
                }
                val n = minOf(len, raw.size - idx)
                System.arraycopy(raw, idx, b, off, n)
                idx += n
                return n
            }
        }
        val res = StringsExtractor.extract(intermittentStream, raw.size.toLong(), minLength = 4)
        val token = res.strings.firstOrNull { it.value == "SentinelToken" }
        assertTrue("Expected SentinelToken to be extracted despite leading zero-read", token != null)
        // 2 null bytes + 3 leading spaces = byte offset 5
        assertEquals(5L, token!!.offset)
    }

    @Test
    fun hexFormatter_clampsNegativeOffsetZeroPageSizeAndPreventsLongOverflow() {
        val page = HexFormatter.formatPage(
            offset = -10L,
            totalFileSizeBytes = -5L,
            bytes = byteArrayOf(0x41, 0x42),
            pageSize = 0
        )
        assertEquals(0L, page.offset)
        assertEquals(1, page.pageSize)
        assertEquals(0L, page.totalFileSizeBytes)
        assertFalse(page.hasPreviousPage)
        assertFalse(page.hasNextPage)

        val hugeOffsetPage = HexFormatter.formatPage(
            offset = Long.MAX_VALUE - 4L,
            totalFileSizeBytes = Long.MAX_VALUE,
            bytes = byteArrayOf(0x01, 0x02),
            pageSize = 256
        )
        assertTrue(hugeOffsetPage.hasNextPage)
        assertEquals(Long.MAX_VALUE - 1L, hugeOffsetPage.nextOffset)
    }
}
