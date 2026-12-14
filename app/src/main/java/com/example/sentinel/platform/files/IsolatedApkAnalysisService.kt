package com.example.sentinel.platform.files

import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import android.os.Process
import com.example.sentinel.engine.common.ResourceBudget
import com.example.sentinel.engine.file.ApkDeepAnalysisJson
import com.example.sentinel.engine.file.ApkDeepAnalysisReport
import com.example.sentinel.engine.file.ApkDeepAnalysisStatus
import com.example.sentinel.engine.file.ApkDeepAnalyzer
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.LayeredFileClassification
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SeekableByteSource
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.file.StructureValidationState
import java.io.FileInputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/**
 * Isolated Android service (`android:isolatedProcess="true"`, `android:exported="false"`)
 * executing untrusted APK structural validation, binary AXML manifest parsing,
 * DEX header inspection, native ABI inventory, and apksig verification.
 *
 * Security invariants:
 * - Has zero filesystem, Room, network, or Android permission access (isolatedProcess sandbox).
 * - Accepts ONLY a read-only ParcelFileDescriptor + tiny metadata bundle.
 * - Streams via FileChannel.read(buffer, offset) without loading the full APK into RAM.
 * - Enforces a strict 100 MiB size cap and <= 64 KiB Binder response cap.
 * - Never executes, loads, or installs any code from the inspected file.
 */
class IsolatedApkAnalysisService : Service() {

    private lateinit var workerThread: HandlerThread
    private lateinit var serviceMessenger: Messenger

    override fun onCreate() {
        super.onCreate()
        workerThread = HandlerThread("SentinelIsolatedApkWorker", Process.THREAD_PRIORITY_BACKGROUND)
        workerThread.start()
        val handler = object : Handler(workerThread.looper) {
            override fun handleMessage(msg: Message) {
                if (msg.what != MSG_ANALYZE_APK) return
                handleAnalyzeRequest(msg)
            }
        }
        serviceMessenger = Messenger(handler)
    }

    override fun onBind(intent: Intent?): IBinder = serviceMessenger.binder

    override fun onDestroy() {
        workerThread.quitSafely()
        super.onDestroy()
    }

    private fun handleAnalyzeRequest(msg: Message) {
        val replyTo = msg.replyTo ?: return
        val data = msg.data
        data.classLoader = ParcelFileDescriptor::class.java.classLoader
        val pfd: ParcelFileDescriptor? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            data.getParcelable(EXTRA_PFD, ParcelFileDescriptor::class.java)
        } else {
            @Suppress("DEPRECATION")
            data.getParcelable(EXTRA_PFD)
        }
        val declaredExtension = data.getString(EXTRA_DECLARED_EXTENSION)

        val responseJson: String = try {
            if (pfd == null) {
                ApkDeepAnalysisJson.encodeBounded(
                    failureReport(
                        declaredExtension = declaredExtension,
                        code = "ISOLATED_MISSING_FD",
                        message = "No read-only file descriptor was passed to the isolated APK parser."
                    )
                )
            } else {
                pfd.use { descriptor ->
                    FileInputStream(descriptor.fileDescriptor).use { fis ->
                        val channel = fis.channel
                        val size = channel.size()
                        if (size > ResourceBudget.HARD_IMPORT_CAP_BYTES) {
                            ApkDeepAnalysisJson.encodeBounded(
                                failureReport(
                                    declaredExtension = declaredExtension,
                                    code = "ISOLATED_SIZE_CAP_EXCEEDED",
                                    message = "File exceeds the 100 MiB isolated APK analysis limit."
                                )
                            )
                        } else {
                            val source = FileChannelByteSource(channel, size)
                            val report = ApkDeepAnalyzer.analyze(
                                source = source,
                                declaredExtension = declaredExtension
                            )
                            ApkDeepAnalysisJson.encodeBounded(report)
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            ApkDeepAnalysisJson.encodeBounded(
                failureReport(
                    declaredExtension = declaredExtension,
                    code = "ISOLATED_PARSER_EXCEPTION",
                    message = "Isolated parser stopped with ${t::class.simpleName}."
                )
            )
        }

        val reply = Message.obtain(null, MSG_ANALYZE_RESULT).apply {
            this.data = Bundle().apply {
                putString(EXTRA_REPORT_JSON, responseJson)
            }
        }
        runCatching { replyTo.send(reply) }
    }

    private fun failureReport(
        declaredExtension: String?,
        code: String,
        message: String
    ): ApkDeepAnalysisReport = ApkDeepAnalysisReport(
        status = ApkDeepAnalysisStatus.FAILED,
        layeredClassification = LayeredFileClassification(
            containerFormat = FileType.ZIP,
            declaredExtension = declaredExtension,
            packageFormat = PackageFormat.UNVERIFIED,
            structureValidation = StructureValidationState.FAILED,
            signatureStatus = SignatureStatus.NOT_CHECKED,
            summaryNote = message
        ),
        errorCode = code,
        errorMessage = message
    )

    private class FileChannelByteSource(
        private val channel: FileChannel,
        override val sizeBytes: Long
    ) : SeekableByteSource {
        override fun readAt(
            offset: Long,
            destination: ByteArray,
            destOffset: Int,
            length: Int
        ): Int {
            if (offset < 0L || offset >= sizeBytes || length <= 0) return 0
            val toRead = minOf(length.toLong(), sizeBytes - offset).toInt()
            val bb = ByteBuffer.wrap(destination, destOffset, toRead)
            var total = 0
            var curOffset = offset
            while (total < toRead) {
                val n = channel.read(bb, curOffset)
                if (n <= 0) break
                total += n
                curOffset += n.toLong()
            }
            return total
        }
    }

    companion object {
        const val MSG_ANALYZE_APK = 1001
        const val MSG_ANALYZE_RESULT = 1002
        const val EXTRA_PFD = "extra_pfd"
        const val EXTRA_DECLARED_EXTENSION = "extra_declared_extension"
        const val EXTRA_REPORT_JSON = "extra_report_json"
    }
}
