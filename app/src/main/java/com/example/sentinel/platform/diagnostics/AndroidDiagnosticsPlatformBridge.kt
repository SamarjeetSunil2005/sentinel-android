package com.example.sentinel.platform.diagnostics

import android.content.Context
import android.os.Build
import androidx.core.content.FileProvider
import com.example.BuildConfig
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.domain.repository.DiagnosticsPlatformBridge
import com.example.sentinel.domain.repository.QuarantineDirStatus
import com.example.sentinel.domain.repository.SettingsRepository
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.platform.files.SafSampleQuarantineStore
import java.io.File
import java.security.SecureRandom

class AndroidDiagnosticsPlatformBridge(
    private val context: Context,
    private val settingsRepository: SettingsRepository,
    private val quarantineRootDir: File = File(context.noBackupFilesDir, SafSampleQuarantineStore.QUARANTINE_DIR_NAME),
    private val exportRootDir: File = File(context.cacheDir, "diagnostics_exports")
) : DiagnosticsPlatformBridge {

    override val appVersion: String = BuildConfig.VERSION_NAME

    override val androidVersion: String = Build.VERSION.RELEASE ?: "Unknown"

    override val apiLevel: Int = Build.VERSION.SDK_INT

    override val deviceManufacturerModel: String =
        listOfNotNull(Build.MANUFACTURER?.trim(), Build.MODEL?.trim())
            .filter { it.isNotEmpty() }
            .joinToString(" ")
            .ifBlank { "Unknown" }

    override val environmentLabel: String
        get() {
            val fp = Build.FINGERPRINT.orEmpty().lowercase()
            val model = Build.MODEL.orEmpty().lowercase()
            val brand = Build.BRAND.orEmpty().lowercase()
            val hardware = Build.HARDWARE.orEmpty().lowercase()
            return when {
                fp.contains("robolectric") || hardware == "robolectric" -> "JVM_ROBOLECTRIC_TEST"
                fp.contains("generic") ||
                    fp.contains("emulator") ||
                    model.contains("emulator") ||
                    model.contains("sdk_gphone") ||
                    brand == "generic" -> "ANDROID_EMULATOR"
                else -> "ANDROID_DEVICE"
            }
        }

    override fun inspectQuarantineDirectory(): QuarantineDirStatus {
        val exists = quarantineRootDir.exists() && quarantineRootDir.isDirectory
        val writable = if (exists) quarantineRootDir.canWrite() else quarantineRootDir.parentFile?.canWrite() == true
        var fileCount = 0
        var totalBytes = 0L
        if (exists) {
            quarantineRootDir.listFiles()?.forEach { f ->
                if (f.isFile) {
                    fileCount++
                    totalBytes += f.length()
                }
            }
        }
        return QuarantineDirStatus(
            exists = exists,
            writable = writable,
            fileCount = fileCount,
            totalBytes = totalBytes
        )
    }

    override suspend fun runQuarantineIoSelfTest(): Pair<Boolean, String> {
        if (!quarantineRootDir.exists() && !quarantineRootDir.mkdirs()) {
            return false to "Private quarantine directory could not be created."
        }
        val probeFile = File(quarantineRootDir, ".st_probe_${Ulid.generate()}")
        return try {
            val payload = ByteArray(128).also { SecureRandom().nextBytes(it) }
            probeFile.writeBytes(payload)
            val readBack = probeFile.readBytes()
            val matched = readBack.contentEquals(payload)
            val deleted = probeFile.delete()
            if (matched && deleted) {
                true to "Created, verified 128-byte random test file, and removed cleanly."
            } else {
                false to "Quarantine write/read/delete probe returned matched=$matched, deleted=$deleted."
            }
        } catch (e: Exception) {
            probeFile.delete()
            false to "Quarantine I/O probe failed (${e::class.simpleName})."
        }
    }

    override suspend fun runDataStoreSelfTest(): Pair<Boolean, String> {
        return try {
            val ok = settingsRepository.runDiagnosticProbe()
            if (ok) {
                true to "Temporary DataStore diagnostic key written, verified, and removed without altering user settings."
            } else {
                false to "DataStore diagnostic key did not round-trip as expected."
            }
        } catch (e: Exception) {
            false to "DataStore probe failed (${e::class.simpleName})."
        }
    }

    override fun getDatabaseFileSizeBytes(): Long {
        val dbFile = context.getDatabasePath(SentinelDatabase.DATABASE_NAME)
        return if (dbFile.exists() && dbFile.isFile) dbFile.length() else 0L
    }

    override suspend fun writeExportFileForShare(fileName: String, content: String): String? {
        val safeName = fileName
            .replace("..", "_")
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .ifBlank { "sentinel_diagnostics.txt" }
        if (!exportRootDir.exists() && !exportRootDir.mkdirs()) return null
        // Clean stale previous exports so cache stays bounded
        exportRootDir.listFiles()?.forEach { old ->
            if (old.isFile && System.currentTimeMillis() - old.lastModified() > 3_600_000L) {
                old.delete()
            }
        }
        val outFile = File(exportRootDir, safeName)
        val rootCanonical = exportRootDir.canonicalFile
        if (outFile.canonicalFile.parentFile != rootCanonical) return null
        outFile.writeText(content, Charsets.UTF_8)
        return try {
            val authority = "${context.packageName}.diagnostics.fileprovider"
            FileProvider.getUriForFile(context, authority, outFile).toString()
        } catch (_: Exception) {
            outFile.toURI().toString()
        }
    }

    override fun clearCachedExports(): Int {
        if (!exportRootDir.exists() || !exportRootDir.isDirectory) return 0
        var removed = 0
        exportRootDir.listFiles()?.forEach { file ->
            if (file.isFile && file.delete()) {
                removed++
            }
        }
        return removed
    }
}
