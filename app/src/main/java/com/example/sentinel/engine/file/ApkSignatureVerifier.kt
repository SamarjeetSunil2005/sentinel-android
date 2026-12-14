package com.example.sentinel.engine.file

import com.android.apksig.ApkVerifier
import com.android.apksig.util.DataSink
import com.android.apksig.util.DataSource
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Pure-JVM cryptographic APK signature verifier backed by Google's official `apksig` library.
 *
 * Verifies APK Signature Schemes v1 (JAR), v2, v3, v3.1, and v4 without executing or installing
 * the APK. Always pairs verified signer digests with an explicit caveat that a valid cryptographic
 * signature proves integrity and publisher consistency, never that the app is safe or benign.
 */
object ApkSignatureVerifier {

    fun verify(source: SeekableByteSource, minCheckedSdkVersion: Int = 26): ApkSignatureSummary {
        return try {
            val dataSource = SeekableApkDataSource(source)
            val result = ApkVerifier.Builder(dataSource)
                .setMinCheckedPlatformVersion(minCheckedSdkVersion)
                .build()
                .verify()

            val schemes = buildList {
                if (result.isVerifiedUsingV1Scheme) add("v1 (JAR)")
                if (result.isVerifiedUsingV2Scheme) add("v2")
                if (result.isVerifiedUsingV3Scheme) add("v3")
                if (result.isVerifiedUsingV31Scheme) add("v3.1")
                if (result.isVerifiedUsingV4Scheme) add("v4")
            }

            val sha256 = MessageDigest.getInstance("SHA-256")
            val digests = result.signerCertificates.mapNotNull { cert ->
                runCatching {
                    sha256.reset()
                    sha256.digest(cert.encoded).joinToString("") { "%02x".format(it) }
                }.getOrNull()
            }.distinct()

            val subjects = result.signerCertificates.mapNotNull { cert ->
                runCatching { cert.subjectX500Principal?.name?.take(160) }.getOrNull()
            }.distinct()

            val errors = collectIssueStrings(result.errors) +
                result.v1SchemeSigners.flatMap { collectIssueStrings(it.errors) } +
                result.v2SchemeSigners.flatMap { collectIssueStrings(it.errors) } +
                result.v3SchemeSigners.flatMap { collectIssueStrings(it.errors) }

            val warnings = collectIssueStrings(result.warnings) +
                result.v1SchemeSigners.flatMap { collectIssueStrings(it.warnings) } +
                result.v2SchemeSigners.flatMap { collectIssueStrings(it.warnings) } +
                result.v3SchemeSigners.flatMap { collectIssueStrings(it.warnings) }

            val status = when {
                result.isVerified && digests.isNotEmpty() -> SignatureStatus.VERIFIED
                errors.any { msg ->
                    val lower = msg.lowercase()
                    lower.contains("no jar signatures") ||
                        lower.contains("not signed") ||
                        lower.contains("no apk signature")
                } && schemes.isEmpty() && digests.isEmpty() -> SignatureStatus.UNSIGNED_OR_UNKNOWN
                errors.isNotEmpty() -> SignatureStatus.INVALID
                else -> SignatureStatus.UNSIGNED_OR_UNKNOWN
            }

            ApkSignatureSummary(
                status = status,
                verifiedSchemes = schemes,
                signerSha256Digests = digests,
                signerSubjects = subjects,
                warnings = warnings.distinct().take(12),
                errors = errors.distinct().take(12),
                caveatNote = ApkSignatureSummary.SIGNATURE_HONESTY_CAVEAT
            )
        } catch (t: Throwable) {
            val msg = t.message?.take(200) ?: t::class.simpleName ?: "Signature verification failed"
            ApkSignatureSummary(
                status = SignatureStatus.INVALID,
                errors = listOf("APK signature verification error: $msg"),
                caveatNote = ApkSignatureSummary.SIGNATURE_HONESTY_CAVEAT
            )
        }
    }

    private fun collectIssueStrings(issues: List<ApkVerifier.IssueWithParams>): List<String> =
        issues.map { it.toString().take(240) }
}

/**
 * Adapts Sentinel's pure-Kotlin SeekableByteSource to apksig's DataSource interface
 * without loading the entire APK into RAM.
 */
private class SeekableApkDataSource(
    private val source: SeekableByteSource,
    private val baseOffset: Long = 0L,
    private val sliceSize: Long = source.sizeBytes
) : DataSource {

    override fun size(): Long = sliceSize

    override fun feed(offset: Long, size: Long, dest: DataSink) {
        if (offset < 0L || size < 0L || offset + size > sliceSize) {
            throw IndexOutOfBoundsException("offset=$offset size=$size sliceSize=$sliceSize")
        }
        if (size == 0L) return
        val buf = ByteArray(minOf(size, 65_536L).toInt())
        var remaining = size
        var currentOffset = baseOffset + offset
        while (remaining > 0L) {
            val toRead = minOf(remaining, buf.size.toLong()).toInt()
            val read = source.readAt(currentOffset, buf, 0, toRead)
            if (read <= 0) break
            dest.consume(buf, 0, read)
            currentOffset += read.toLong()
            remaining -= read.toLong()
        }
    }

    override fun getByteBuffer(offset: Long, size: Int): ByteBuffer {
        if (offset < 0L || size < 0 || offset + size.toLong() > sliceSize) {
            throw IndexOutOfBoundsException("offset=$offset size=$size sliceSize=$sliceSize")
        }
        val out = ByteArray(size)
        var total = 0
        while (total < size) {
            val read = source.readAt(baseOffset + offset + total.toLong(), out, total, size - total)
            if (read <= 0) break
            total += read
        }
        return ByteBuffer.wrap(out, 0, total)
    }

    override fun copyTo(offset: Long, size: Int, dest: ByteBuffer) {
        val bb = getByteBuffer(offset, size)
        dest.put(bb)
    }

    override fun slice(offset: Long, size: Long): DataSource {
        if (offset < 0L || size < 0L || offset + size > sliceSize) {
            throw IndexOutOfBoundsException("offset=$offset size=$size sliceSize=$sliceSize")
        }
        return SeekableApkDataSource(source, baseOffset + offset, size)
    }
}
