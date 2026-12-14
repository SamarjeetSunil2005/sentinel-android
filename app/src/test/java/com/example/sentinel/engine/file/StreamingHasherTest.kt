package com.example.sentinel.engine.file

import com.example.sentinel.engine.common.ResourceBudget
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.concurrent.atomic.AtomicInteger

class StreamingHasherTest {

    @Test
    fun `empty input produces standard RFC cryptographic digests`() {
        val out = ByteArrayOutputStream()
        val result = StreamingHasher.copyAndHash(
            input = ByteArrayInputStream(ByteArray(0)),
            output = out
        )

        assertEquals(0L, result.totalBytes)
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", result.sha256)
        assertEquals("da39a3ee5e6b4b0d3255bfef95601890afd80709", result.sha1)
        assertEquals("d41d8cd98f00b204e9800998ecf8427e", result.md5)
        assertEquals(0, result.headerBytes.size)
        assertEquals(0, out.size())
    }

    @Test
    fun `known abc test vector matches NIST SHA256 SHA1 MD5`() {
        val inputBytes = "abc".toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        val result = StreamingHasher.copyAndHash(
            input = ByteArrayInputStream(inputBytes),
            output = out
        )

        assertEquals(3L, result.totalBytes)
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", result.sha256)
        assertEquals("a9993e364706816aba3e25717850c26c9cd0d89d", result.sha1)
        assertEquals("900150983cd24fb0d6963f7d28e17f72", result.md5)
        assertArrayEquals(inputBytes, out.toByteArray())
        assertArrayEquals(inputBytes, result.headerBytes)
    }

    @Test
    fun `multi-chunk stream copies exact bytes and caps captured header probe`() {
        val payload = ByteArray(150_000) { idx -> (idx % 251).toByte() }
        val out = ByteArrayOutputStream()
        val budget = ResourceBudget(
            maxImportBytes = 200_000L,
            streamingBufferBytes = 4096,
            headerProbeBytes = 256
        )
        val progressCalls = AtomicInteger(0)

        val result = StreamingHasher.copyAndHash(
            input = ByteArrayInputStream(payload),
            output = out,
            budget = budget,
            onProgress = { progressCalls.incrementAndGet() }
        )

        assertEquals(150_000L, result.totalBytes)
        assertArrayEquals(payload, out.toByteArray())
        assertEquals(256, result.headerBytes.size)
        assertArrayEquals(payload.copyOf(256), result.headerBytes)
        assertTrue(progressCalls.get() >= 30)
    }

    @Test
    fun `exceeding maxImportBytes aborts immediately with ImportSizeLimitExceededException`() {
        val payload = ByteArray(10_000) { 0x41 }
        val budget = ResourceBudget(
            maxImportBytes = 4096L,
            streamingBufferBytes = 2048,
            headerProbeBytes = 128
        )

        try {
            StreamingHasher.copyAndHash(
                input = ByteArrayInputStream(payload),
                output = ByteArrayOutputStream(),
                budget = budget
            )
            fail("Expected ImportSizeLimitExceededException")
        } catch (ex: ImportSizeLimitExceededException) {
            assertEquals(4096L, ex.limitBytes)
            assertTrue(ex.observedBytes > 4096L)
        }
    }

    @Test
    fun `cancellation callback aborts stream processing cooperatively`() {
        val payload = ByteArray(32_768) { 0x22 }
        val budget = ResourceBudget(
            maxImportBytes = 64_000L,
            streamingBufferBytes = 2048,
            headerProbeBytes = 128
        )
        var chunksSeen = 0

        try {
            StreamingHasher.copyAndHash(
                input = ByteArrayInputStream(payload),
                output = ByteArrayOutputStream(),
                budget = budget,
                checkCancelled = {
                    chunksSeen++
                    if (chunksSeen >= 3) throw StreamCancelledException()
                }
            )
            fail("Expected StreamCancelledException")
        } catch (_: StreamCancelledException) {
            assertEquals(3, chunksSeen)
        }
    }

    @Test
    fun `exact maxImportBytes boundary succeeds while one byte over fails`() {
        val exact = ByteArray(4096) { 0x7A }
        val budget = ResourceBudget(maxImportBytes = 4096L, streamingBufferBytes = 1024, headerProbeBytes = 64)
        val ok = StreamingHasher.copyAndHash(ByteArrayInputStream(exact), ByteArrayOutputStream(), budget)
        assertEquals(4096L, ok.totalBytes)

        val overByOne = ByteArray(4097) { 0x7A }
        try {
            StreamingHasher.copyAndHash(ByteArrayInputStream(overByOne), ByteArrayOutputStream(), budget)
            fail("Expected ImportSizeLimitExceededException for 1 byte over cap")
        } catch (ex: ImportSizeLimitExceededException) {
            assertEquals(4096L, ex.limitBytes)
            assertEquals(4097L, ex.observedBytes)
        }
    }

    @Test
    fun `throttled progress reduces callback volume while always emitting final total`() {
        val payload = ByteArray(200_000) { 0x11 }
        val budget = ResourceBudget(maxImportBytes = 500_000L, streamingBufferBytes = 4096, headerProbeBytes = 64)
        val emitted = mutableListOf<Long>()
        StreamingHasher.copyAndHash(
            input = ByteArrayInputStream(payload),
            output = null,
            budget = budget,
            onProgress = { emitted.add(it) },
            progressMinBytesDelta = 64L * 1024L,
            progressMinIntervalNanos = 10_000_000_000L
        )
        assertTrue("Expected throttled progress calls (< 10), got ${emitted.size}", emitted.size in 1..10)
        assertEquals(200_000L, emitted.last())
    }

    @Test
    fun `stalled stream returning repeated zero reads throws IOException instead of spinning forever`() {
        val stallingInput = object : java.io.InputStream() {
            override fun read(): Int = 0
            override fun read(b: ByteArray, off: Int, len: Int): Int = 0
        }
        try {
            StreamingHasher.copyAndHash(stallingInput, null)
            fail("Expected IOException on stalled zero-read stream")
        } catch (ex: java.io.IOException) {
            assertTrue(ex.message.orEmpty().contains("zero-byte reads"))
        }
    }
}
