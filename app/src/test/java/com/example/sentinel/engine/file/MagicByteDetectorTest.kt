package com.example.sentinel.engine.file

import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MagicByteDetectorTest {

    @Test
    fun `detects common benign binary and text magic signatures accurately`() {
        val png = byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00)
        assertEquals(FileType.PNG, MagicByteDetector.detect(png, png.size.toLong()).detectedType)

        val jpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x00, 0x10)
        assertEquals(FileType.JPEG, MagicByteDetector.detect(jpeg, jpeg.size.toLong()).detectedType)

        val webp = "RIFF\u0024\u0000\u0000\u0000WEBPVP8 ".toByteArray(Charsets.ISO_8859_1)
        assertEquals(FileType.WEBP, MagicByteDetector.detect(webp, webp.size.toLong()).detectedType)

        val pdf = "%PDF-1.7\n1 0 obj\n<<>>\nendobj\n".toByteArray(Charsets.US_ASCII)
        assertEquals(FileType.PDF, MagicByteDetector.detect(pdf, pdf.size.toLong()).detectedType)

        val elf = byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00)
        assertEquals(FileType.ELF, MagicByteDetector.detect(elf, elf.size.toLong()).detectedType)

        // Synthetic valid PE header (MZ + e_lfanew = 0x80 -> PE\0\0)
        val pe = ByteArray(140)
        pe[0] = 0x4D; pe[1] = 0x5A
        pe[60] = 0x80.toByte()
        pe[128] = 0x50; pe[129] = 0x45; pe[130] = 0x00; pe[131] = 0x00
        assertEquals(FileType.PE, MagicByteDetector.detect(pe, pe.size.toLong()).detectedType)

        val zip = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00)
        assertEquals(FileType.ZIP, MagicByteDetector.detect(zip, zip.size.toLong()).detectedType)

        val apkHeader = byteArrayOf(0x50, 0x4B, 0x03, 0x04) + "....AndroidManifest.xml".toByteArray(Charsets.US_ASCII)
        assertEquals(FileType.APK_ARCHIVE, MagicByteDetector.detect(apkHeader, apkHeader.size.toLong()).detectedType)

        val gzip = byteArrayOf(0x1F, 0x8B.toByte(), 0x08, 0x00)
        assertEquals(FileType.GZIP, MagicByteDetector.detect(gzip, gzip.size.toLong()).detectedType)

        val tar = ByteArray(300)
        "ustar".toByteArray(Charsets.US_ASCII).copyInto(tar, destinationOffset = 257)
        assertEquals(FileType.TAR, MagicByteDetector.detect(tar, tar.size.toLong()).detectedType)

        val text = "Hello SENTINEL static workstation.\nLine 2.".toByteArray(Charsets.UTF_8)
        assertEquals(FileType.TEXT_UTF8, MagicByteDetector.detect(text, text.size.toLong()).detectedType)

        assertEquals(FileType.EMPTY, MagicByteDetector.detect(ByteArray(0), 0L).detectedType)

        val randomBinary = byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x00, 0xFE.toByte(), 0xAA.toByte(), 0x11)
        assertEquals(FileType.UNKNOWN_BINARY, MagicByteDetector.detect(randomBinary, randomBinary.size.toLong()).detectedType)
    }

    @Test
    fun `matching extension and MIME produces NOT_FLAGGED with zero findings`() {
        val pdf = "%PDF-1.7\n%benign".toByteArray(Charsets.US_ASCII)
        val result = GenericFileAnalyzer.analyze(
            originalFileName = "report.pdf",
            declaredMime = "application/pdf",
            sizeBytes = pdf.size.toLong(),
            headerBytes = pdf
        )

        assertEquals(FileType.PDF, result.detection.detectedType)
        assertEquals(Verdict.NOT_FLAGGED, result.verdict)
        assertTrue(result.findings.isEmpty())
        assertTrue(result.checksRun.isNotEmpty())
        assertTrue(result.checksNotRun.any { it.contains("isolated-process", ignoreCase = true) })
    }

    @Test
    fun `executable disguised with pdf extension flags FS-GEN-001 as SUSPICIOUS`() {
        val elf = byteArrayOf(0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00)
        val result = GenericFileAnalyzer.analyze(
            originalFileName = "invoice.pdf",
            declaredMime = "application/pdf",
            sizeBytes = elf.size.toLong(),
            headerBytes = elf
        )

        assertEquals(FileType.ELF, result.detection.detectedType)
        assertEquals(Verdict.SUSPICIOUS, result.verdict)
        assertEquals(1, result.findings.size)
        val finding = result.findings.first()
        assertEquals("FS-GEN-001", finding.code)
        assertEquals(Severity.MEDIUM, finding.severity)
        assertEquals(EvidenceClass.HEURISTIC, finding.evidenceClass)
    }

    @Test
    fun `empty file records informational FS-GEN-006 observation and stays NOT_FLAGGED`() {
        val result = GenericFileAnalyzer.analyze(
            originalFileName = "empty.txt",
            declaredMime = "text/plain",
            sizeBytes = 0L,
            headerBytes = ByteArray(0)
        )

        assertEquals(FileType.EMPTY, result.detection.detectedType)
        assertEquals(Verdict.NOT_FLAGGED, result.verdict)
        assertEquals(1, result.findings.size)
        assertEquals("FS-GEN-006", result.findings.first().code)
        assertEquals(EvidenceClass.OBSERVATION, result.findings.first().evidenceClass)
    }
}
