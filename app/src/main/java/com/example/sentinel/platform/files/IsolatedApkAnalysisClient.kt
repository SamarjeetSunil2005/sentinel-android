package com.example.sentinel.platform.files

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.ParcelFileDescriptor
import com.example.sentinel.domain.platform.IsolatedApkAnalysisOutcome
import com.example.sentinel.domain.platform.IsolatedApkAnalyzer
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.file.ApkDeepAnalysisJson
import com.example.sentinel.engine.file.GenericFileAnalyzer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File

/**
 * Main-process IPC client for [IsolatedApkAnalysisService].
 *
 * Security invariants (Audit C-04):
 * - Opens quarantine files strictly read-only (`MODE_READ_ONLY`) inside `platform/files/`.
 * - Always unbinds the isolated service and closes the ParcelFileDescriptor in `finally`.
 * - Enforces a strict wall-clock timeout.
 * - NEVER falls back to running deep APK analysis in the main app process if binding fails,
 *   times out, or the isolated process crashes.
 */
class IsolatedApkAnalysisClient(
    private val context: Context,
    private val quarantineRootDir: File = File(context.noBackupFilesDir, SafSampleQuarantineStore.QUARANTINE_DIR_NAME)
) : IsolatedApkAnalyzer {

    override suspend fun analyzeInIsolatedProcess(
        quarantineRelativePath: String,
        declaredFileName: String?,
        timeoutMs: Long
    ): IsolatedApkAnalysisOutcome {
        val file = resolveSafeQuarantineFile(quarantineRelativePath)
            ?: return IsolatedApkAnalysisOutcome.Unavailable(
                reasonCode = DiagnosticErrorCatalog.FS_SOURCE_UNAVAILABLE,
                userMessage = "Temporary quarantined file is no longer available on device."
            )
        if (!file.exists() || !file.isFile) {
            return IsolatedApkAnalysisOutcome.Unavailable(
                reasonCode = DiagnosticErrorCatalog.FS_SOURCE_UNAVAILABLE,
                userMessage = "Temporary quarantined file has been deleted. Re-import the APK to run deep inspection."
            )
        }

        val pfd = try {
            ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY)
        } catch (t: Throwable) {
            return IsolatedApkAnalysisOutcome.Unavailable(
                reasonCode = DiagnosticErrorCatalog.FS_SOURCE_UNAVAILABLE,
                userMessage = "Could not open quarantined file read-only for isolated inspection."
            )
        }

        val replyThread = HandlerThread("SentinelIsolatedApkClientReply")
        replyThread.start()
        val deferred = CompletableDeferred<IsolatedApkAnalysisOutcome>()
        var bound = false

        val replyMessenger = Messenger(object : Handler(replyThread.looper) {
            override fun handleMessage(msg: Message) {
                if (msg.what != IsolatedApkAnalysisService.MSG_ANALYZE_RESULT) return
                val json = msg.data?.getString(IsolatedApkAnalysisService.EXTRA_REPORT_JSON)
                val report = ApkDeepAnalysisJson.decode(json)
                if (report != null) {
                    deferred.complete(IsolatedApkAnalysisOutcome.Completed(report))
                } else {
                    deferred.complete(
                        IsolatedApkAnalysisOutcome.Crashed(
                            "Isolated APK parser returned an unreadable response payload."
                        )
                    )
                }
            }
        })

        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                if (service == null) {
                    deferred.complete(
                        IsolatedApkAnalysisOutcome.Unavailable(
                            reasonCode = DiagnosticErrorCatalog.FS_ISOLATED_PARSER_UNAVAILABLE,
                            userMessage = "Isolated APK parser binder was unavailable."
                        )
                    )
                    return
                }
                val request = Message.obtain(null, IsolatedApkAnalysisService.MSG_ANALYZE_APK).apply {
                    this.replyTo = replyMessenger
                    this.data = Bundle().apply {
                        putParcelable(IsolatedApkAnalysisService.EXTRA_PFD, pfd)
                        putString(
                            IsolatedApkAnalysisService.EXTRA_DECLARED_EXTENSION,
                            GenericFileAnalyzer.extractExtension(declaredFileName)
                        )
                    }
                }
                try {
                    Messenger(service).send(request)
                } catch (t: Throwable) {
                    deferred.complete(
                        IsolatedApkAnalysisOutcome.Crashed(
                            "IPC send to isolated APK service failed (${t::class.simpleName})."
                        )
                    )
                }
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                deferred.complete(
                    IsolatedApkAnalysisOutcome.Crashed(
                        "Isolated APK analysis process disconnected unexpectedly."
                    )
                )
            }

            override fun onBindingDied(name: ComponentName?) {
                deferred.complete(
                    IsolatedApkAnalysisOutcome.Crashed(
                        "Isolated APK analysis process terminated during inspection."
                    )
                )
            }

            override fun onNullBinding(name: ComponentName?) {
                deferred.complete(
                    IsolatedApkAnalysisOutcome.Unavailable(
                        reasonCode = DiagnosticErrorCatalog.FS_ISOLATED_PARSER_UNAVAILABLE,
                        userMessage = "Isolated APK service returned a null binding."
                    )
                )
            }
        }

        return try {
            val intent = Intent(context, IsolatedApkAnalysisService::class.java)
            bound = try {
                context.bindService(
                    intent,
                    connection,
                    Context.BIND_AUTO_CREATE or Context.BIND_IMPORTANT
                )
            } catch (_: SecurityException) {
                false
            } catch (_: Exception) {
                false
            }

            if (!bound) {
                return IsolatedApkAnalysisOutcome.Unavailable(
                    reasonCode = DiagnosticErrorCatalog.FS_ISOLATED_PARSER_UNAVAILABLE,
                    userMessage = "Isolated APK analysis service could not be started on this runtime. Main-process fallback is intentionally disabled for safety."
                )
            }

            withTimeoutOrNull(timeoutMs) { deferred.await() }
                ?: IsolatedApkAnalysisOutcome.TimedOut(timeoutMs)
        } finally {
            if (bound) {
                runCatching { context.unbindService(connection) }
            }
            runCatching { pfd.close() }
            replyThread.quitSafely()
        }
    }

    private fun resolveSafeQuarantineFile(relativePath: String): File? {
        if (relativePath.isBlank() ||
            relativePath.contains('/') ||
            relativePath.contains('\\') ||
            relativePath.contains("..") ||
            relativePath.contains('\u0000') ||
            relativePath.endsWith(SafSampleQuarantineStore.STAGING_SUFFIX)
        ) {
            return null
        }
        val candidate = File(quarantineRootDir, relativePath)
        val rootCanonical = quarantineRootDir.canonicalPath
        val candidateCanonical = candidate.canonicalPath
        return if (candidateCanonical.startsWith(rootCanonical + File.separator)) candidate else null
    }
}
