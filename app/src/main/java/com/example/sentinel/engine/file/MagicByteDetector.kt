package com.example.sentinel.engine.file

import com.example.sentinel.engine.file.StreamingHasher.toLowerHex
import com.example.sentinel.engine.model.Confidence
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

/**
 * Pure Kotlin magic-byte detector. Never trusts filename extensions or declared MIME types.
 */
object MagicByteDetector {

    fun detect(headerBytes: ByteArray, totalSizeBytes: Long): FileTypeDetection {
        if (totalSizeBytes == 0L || headerBytes.isEmpty()) {
            return FileTypeDetection(
                detectedType = FileType.EMPTY,
                signatureLabel = "0 bytes",
                magicHexPreview = "",
                confidence = Confidence.HIGH
            )
        }

        val preview = headerBytes.copyOf(minOf(16, headerBytes.size)).toLowerHex()
            .chunked(2).joinToString(" ").uppercase()

        // PNG: 89 50 4E 47 0D 0A 1A 0A
        if (headerBytes.startsWithBytes(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A)) {
            return FileTypeDetection(FileType.PNG, "PNG signature (89 50 4E 47)", preview, Confidence.HIGH)
        }

        // JPEG: FF D8 FF
        if (headerBytes.startsWithBytes(0xFF, 0xD8, 0xFF)) {
            return FileTypeDetection(FileType.JPEG, "JPEG SOI marker (FF D8 FF)", preview, Confidence.HIGH)
        }

        // GIF: GIF87a or GIF89a
        if (headerBytes.startsWithAscii("GIF87a") || headerBytes.startsWithAscii("GIF89a")) {
            return FileTypeDetection(FileType.GIF, "GIF header (GIF87a/89a)", preview, Confidence.HIGH)
        }

        // WebP: RIFF....WEBP
        if (headerBytes.size >= 12 &&
            headerBytes.startsWithAscii("RIFF") &&
            headerBytes.matchesAsciiAt(8, "WEBP")
        ) {
            return FileTypeDetection(FileType.WEBP, "RIFF/WEBP container", preview, Confidence.HIGH)
        }

        // PDF: %PDF- within first 1024 bytes (per PDF spec tolerance)
        val pdfProbeLen = minOf(headerBytes.size, 1024)
        if (indexOfAscii(headerBytes, pdfProbeLen, "%PDF-") >= 0) {
            return FileTypeDetection(FileType.PDF, "PDF header (%PDF-)", preview, Confidence.HIGH)
        }

        // ELF: 7F 45 4C 46
        if (headerBytes.startsWithBytes(0x7F, 0x45, 0x4C, 0x46)) {
            return FileTypeDetection(FileType.ELF, "ELF magic (7F 45 4C 46)", preview, Confidence.HIGH)
        }

        // PE: MZ + validated e_lfanew pointing to PE\0\0 within captured header
        if (headerBytes.startsWithBytes(0x4D, 0x5A) && isValidPeHeader(headerBytes)) {
            return FileTypeDetection(FileType.PE, "DOS MZ + PE\\0\\0 header", preview, Confidence.HIGH)
        }

        // ZIP / APK container: PK\x03\x04, PK\x05\x06 (empty zip), PK\x07\x08
        if (headerBytes.startsWithBytes(0x50, 0x4B, 0x03, 0x04) ||
            headerBytes.startsWithBytes(0x50, 0x4B, 0x05, 0x06) ||
            headerBytes.startsWithBytes(0x50, 0x4B, 0x07, 0x08)
        ) {
            val looksLikeApk = indexOfAscii(headerBytes, headerBytes.size, "AndroidManifest.xml") >= 0
            return if (looksLikeApk) {
                FileTypeDetection(
                    FileType.APK_ARCHIVE,
                    "ZIP local header + AndroidManifest.xml header marker (structure unverified)",
                    preview,
                    Confidence.MEDIUM
                )
            } else {
                FileTypeDetection(FileType.ZIP, "ZIP signature (PK 03 04)", preview, Confidence.HIGH)
            }
        }

        // GZIP: 1F 8B
        if (headerBytes.startsWithBytes(0x1F, 0x8B)) {
            return FileTypeDetection(FileType.GZIP, "GZIP magic (1F 8B)", preview, Confidence.HIGH)
        }

        // 7-Zip: 37 7A BC AF 27 1C
        if (headerBytes.startsWithBytes(0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) {
            return FileTypeDetection(FileType.SEVEN_Z, "7z signature", preview, Confidence.HIGH)
        }

        // RAR4 / RAR5: 52 61 72 21 1A 07
        if (headerBytes.startsWithBytes(0x52, 0x61, 0x72, 0x21, 0x1A, 0x07)) {
            return FileTypeDetection(FileType.RAR, "RAR signature", preview, Confidence.HIGH)
        }

        // OLE2 Compound Binary: D0 CF 11 E0 A1 B1 1A E1
        if (headerBytes.startsWithBytes(0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1)) {
            return FileTypeDetection(FileType.OLE_CFB, "OLE2 CFB signature", preview, Confidence.HIGH)
        }

        // POSIX TAR: "ustar" at offset 257
        if (headerBytes.size >= 263 && headerBytes.matchesAsciiAt(257, "ustar")) {
            return FileTypeDetection(FileType.TAR, "POSIX TAR ustar marker @257", preview, Confidence.HIGH)
        }

        // MP3 ID3 tag
        if (headerBytes.startsWithAscii("ID3")) {
            return FileTypeDetection(FileType.MP3, "MP3 ID3v2 header", preview, Confidence.MEDIUM)
        }

        // ISO Base Media / MP4: ftyp box at offset 4
        if (headerBytes.size >= 12 && headerBytes.matchesAsciiAt(4, "ftyp")) {
            return FileTypeDetection(FileType.MP4, "ISO BMFF ftyp box", preview, Confidence.HIGH)
        }

        // UTF-16 BOM
        if (headerBytes.startsWithBytes(0xFF, 0xFE) || headerBytes.startsWithBytes(0xFE, 0xFF)) {
            return FileTypeDetection(FileType.TEXT_UTF16, "UTF-16 Byte Order Mark", preview, Confidence.MEDIUM)
        }

        // UTF-8 text heuristic (no NUL bytes, valid UTF-8, >= 90% printable/whitespace)
        if (looksLikeUtf8Text(headerBytes)) {
            return FileTypeDetection(FileType.TEXT_UTF8, "Valid UTF-8 printable text", preview, Confidence.MEDIUM)
        }

        return FileTypeDetection(
            detectedType = FileType.UNKNOWN_BINARY,
            signatureLabel = "No recognized magic signature",
            magicHexPreview = preview,
            confidence = Confidence.LOW
        )
    }

    private fun isValidPeHeader(bytes: ByteArray): Boolean {
        if (bytes.size < 64) return false
        val peOffset = (bytes[60].toInt() and 0xFF) or
            ((bytes[61].toInt() and 0xFF) shl 8) or
            ((bytes[62].toInt() and 0xFF) shl 16) or
            ((bytes[63].toInt() and 0xFF) shl 24)
        if (peOffset < 64 || peOffset + 4 > bytes.size) return false
        return bytes[peOffset] == 0x50.toByte() &&
            bytes[peOffset + 1] == 0x45.toByte() &&
            bytes[peOffset + 2] == 0x00.toByte() &&
            bytes[peOffset + 3] == 0x00.toByte()
    }

    private fun looksLikeUtf8Text(bytes: ByteArray): Boolean {
        val sampleLen = minOf(bytes.size, 4096)
        // Strip UTF-8 BOM if present
        val start = if (sampleLen >= 3 && bytes.startsWithBytes(0xEF, 0xBB, 0xBF)) 3 else 0
        if (start >= sampleLen) return true

        for (i in start until sampleLen) {
            if (bytes[i] == 0.toByte()) return false
        }

        // Trim potential truncated multi-byte UTF-8 sequence at sample boundary
        var checkLen = sampleLen - start
        if (sampleLen < bytes.size) {
            var back = 0
            while (back < 3 && checkLen > 0 && (bytes[start + checkLen - 1].toInt() and 0xC0) == 0x80) {
                checkLen--
                back++
            }
            if (checkLen > 0 && (bytes[start + checkLen - 1].toInt() and 0x80) != 0) {
                checkLen--
            }
        }
        if (checkLen <= 0) return false

        val decoded = try {
            StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes, start, checkLen))
                .toString()
        } catch (_: CharacterCodingException) {
            return false
        }

        if (decoded.isEmpty()) return false
        var printable = 0
        for (ch in decoded) {
            val isAllowed = ch == '\n' || ch == '\r' || ch == '\t' || !Character.isISOControl(ch)
            if (isAllowed) printable++
        }
        return printable.toDouble() / decoded.length.toDouble() >= 0.92
    }

    private fun ByteArray.startsWithBytes(vararg expected: Int): Boolean {
        if (size < expected.size) return false
        for (i in expected.indices) {
            if ((this[i].toInt() and 0xFF) != expected[i]) return false
        }
        return true
    }

    private fun ByteArray.startsWithAscii(ascii: String): Boolean = matchesAsciiAt(0, ascii)

    private fun ByteArray.matchesAsciiAt(offset: Int, ascii: String): Boolean {
        if (offset < 0 || offset + ascii.length > size) return false
        for (i in ascii.indices) {
            if (this[offset + i].toInt() != ascii[i].code) return false
        }
        return true
    }

    private fun indexOfAscii(haystack: ByteArray, limit: Int, needle: String): Int {
        if (needle.isEmpty() || limit < needle.length) return -1
        val maxStart = limit - needle.length
        for (start in 0..maxStart) {
            var match = true
            for (j in needle.indices) {
                if (haystack[start + j].toInt() != needle[j].code) {
                    match = false
                    break
                }
            }
            if (match) return start
        }
        return -1
    }
}
