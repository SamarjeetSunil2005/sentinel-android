package com.example.sentinel.core.designsystem

import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.file.LayeredFileClassification
import com.example.sentinel.engine.file.PackageFormat
import com.example.sentinel.engine.file.SignatureStatus
import com.example.sentinel.engine.file.StructureValidationState
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.Verdict
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale

/**
 * Presentation-layer mapper converting internal security enums into approachable,
 * plain-English consumer copy while leaving all domain contracts and database values untouched.
 */
object SentinelCopy {

    fun verdictLabel(verdict: Verdict): String = when (verdict) {
        Verdict.NOT_FLAGGED -> "No warning in basic checks"
        Verdict.SUSPICIOUS -> "Needs a closer look"
        Verdict.LIKELY_MALICIOUS -> "High risk"
        Verdict.KNOWN_MALICIOUS -> "Known threat"
        Verdict.UNDETERMINED -> "Incomplete check"
    }

    fun verdictHeadline(verdict: Verdict): String = when (verdict) {
        Verdict.NOT_FLAGGED -> "No warning found in the basic checks."
        Verdict.SUSPICIOUS -> "Something needs a closer look."
        Verdict.LIKELY_MALICIOUS -> "High-risk indicators detected."
        Verdict.KNOWN_MALICIOUS -> "Known malicious indicator found."
        Verdict.UNDETERMINED -> "We couldn't complete the analysis."
    }

    fun verdictSummary(verdict: Verdict): String = when (verdict) {
        Verdict.NOT_FLAGGED ->
            "These results do not prove the file is safe. Only the listed checks were completed."
        Verdict.SUSPICIOUS ->
            "We noticed something unusual in how this file is named or formatted. Review the details below before opening or sharing it."
        Verdict.LIKELY_MALICIOUS ->
            "Multiple strong warning signs were detected during this check. Avoid opening or installing this file."
        Verdict.KNOWN_MALICIOUS ->
            "This file matched a known security warning. Avoid opening or installing it."
        Verdict.UNDETERMINED ->
            "Some checks could not finish, so we cannot give a complete result for this file."
    }

    fun capabilityLabel(state: CapabilityState): String = when (state) {
        CapabilityState.AVAILABLE -> "Available"
        CapabilityState.CONDITIONAL -> "Conditional"
        CapabilityState.UNAVAILABLE -> "Unavailable"
        CapabilityState.UNOBSERVABLE -> "Restricted by Android"
    }

    fun isolationLabel(mode: IsolationMode): String = when (mode) {
        IsolationMode.RESTRICTED_GENERIC -> "Basic file check"
        IsolationMode.ISOLATED_SERVICE -> "Isolated deep inspection"
    }

    fun friendlyFileType(type: FileType): String = when (type) {
        FileType.EMPTY -> "Empty file"
        FileType.APK_ARCHIVE -> "ZIP-based file (.apk candidate)"
        FileType.ZIP -> "ZIP archive"
        FileType.PDF -> "PDF document"
        FileType.PNG -> "PNG image"
        FileType.JPEG -> "JPEG photo"
        FileType.WEBP -> "WebP image"
        FileType.GIF -> "GIF image"
        FileType.ELF -> "Linux / Android binary"
        FileType.PE -> "Windows executable"
        FileType.GZIP -> "Compressed archive (GZIP)"
        FileType.TAR -> "Archive (TAR)"
        FileType.OLE_CFB -> "Legacy Office document"
        FileType.SEVEN_Z -> "7-Zip archive"
        FileType.RAR -> "RAR archive"
        FileType.MP3 -> "MP3 audio"
        FileType.MP4 -> "MP4 video / audio"
        FileType.TEXT_UTF8, FileType.TEXT_UTF16 -> "Text document"
        FileType.UNKNOWN_BINARY -> "Unrecognized binary file"
    }

    fun layeredFileTypeTitle(classification: LayeredFileClassification): String {
        val ext = classification.declaredExtension?.lowercase()
        val isApkExt = ext in setOf("apk", "xapk", "apks", "apkm")
        return when {
            classification.packageFormat == PackageFormat.APK_STRUCTURE_VERIFIED &&
                classification.structureValidation == StructureValidationState.VERIFIED ->
                "Android APK — structure verified"

            classification.packageFormat == PackageFormat.APK_CANDIDATE &&
                classification.structureValidation == StructureValidationState.PARTIAL ->
                "Possible Android application package"

            classification.packageFormat == PackageFormat.APK_CANDIDATE &&
                classification.containerFormat == FileType.ZIP ->
                if (ext != null) "ZIP-based file (.$ext extension)" else "ZIP-based file (APK candidate)"

            classification.packageFormat == PackageFormat.NOT_APK &&
                classification.containerFormat == FileType.ZIP &&
                isApkExt ->
                "ZIP archive with an .$ext extension"

            else -> friendlyFileType(classification.containerFormat)
        }
    }

    fun layeredFileTypeSubtitle(classification: LayeredFileClassification): String? {
        val ext = classification.declaredExtension?.lowercase()
        val isApkExt = ext in setOf("apk", "xapk", "apks", "apkm")
        return when {
            classification.packageFormat == PackageFormat.APK_STRUCTURE_VERIFIED &&
                classification.structureValidation == StructureValidationState.VERIFIED ->
                "Package structure verified; signature and malware safety are separate."

            classification.packageFormat == PackageFormat.APK_CANDIDATE &&
                classification.structureValidation == StructureValidationState.PARTIAL ->
                "Package structure needs further verification."

            classification.packageFormat == PackageFormat.APK_CANDIDATE &&
                classification.containerFormat == FileType.ZIP ->
                "Android package structure has not been checked."

            classification.packageFormat == PackageFormat.NOT_APK &&
                classification.containerFormat == FileType.ZIP &&
                isApkExt ->
                "Android package structure was not confirmed."

            else -> null
        }
    }

    fun structureValidationLabel(state: StructureValidationState): String = when (state) {
        StructureValidationState.VERIFIED -> "Verified"
        StructureValidationState.FAILED -> "Failed validation"
        StructureValidationState.PARTIAL -> "Partial (limit or unsupported feature)"
        StructureValidationState.NOT_RUN -> "Not verified (isolated parser required)"
    }

    fun signatureStatusLabel(status: SignatureStatus): String = when (status) {
        SignatureStatus.VERIFIED -> "Verified"
        SignatureStatus.INVALID -> "Invalid signature"
        SignatureStatus.UNSIGNED_OR_UNKNOWN -> "Unsigned or unknown"
        SignatureStatus.NOT_CHECKED -> "Not checked"
    }

    fun friendlyDate(epochMs: Long): String {
        val formatter = SimpleDateFormat("MMM d, yyyy · h:mm a", Locale.getDefault())
        return formatter.format(Date(epochMs))
    }

    fun friendlyDateGroup(epochMs: Long, nowMs: Long = System.currentTimeMillis()): String {
        val target = Calendar.getInstance().apply { timeInMillis = epochMs }
        val today = Calendar.getInstance().apply { timeInMillis = nowMs }

        if (target.get(Calendar.YEAR) == today.get(Calendar.YEAR) &&
            target.get(Calendar.DAY_OF_YEAR) == today.get(Calendar.DAY_OF_YEAR)
        ) {
            return "Today"
        }

        val yesterday = Calendar.getInstance().apply {
            timeInMillis = nowMs
            add(Calendar.DAY_OF_YEAR, -1)
        }
        if (target.get(Calendar.YEAR) == yesterday.get(Calendar.YEAR) &&
            target.get(Calendar.DAY_OF_YEAR) == yesterday.get(Calendar.DAY_OF_YEAR)
        ) {
            return "Yesterday"
        }

        val sevenDaysAgoMs = nowMs - 7L * 86_400_000L
        if (epochMs >= sevenDaysAgoMs && epochMs <= nowMs) {
            return "Earlier this week"
        }

        val monthFormatter = SimpleDateFormat("MMMM yyyy", Locale.getDefault())
        return monthFormatter.format(Date(epochMs))
    }

    fun friendlyCheckName(technicalCheck: String): String = when {
        technicalCheck.contains("quarantine", ignoreCase = true) ->
            "Copied privately on your device without opening or running it"
        technicalCheck.contains("SHA-256", ignoreCase = true) ->
            "Generated unique file fingerprints (hashes)"
        technicalCheck.contains("Magic-byte", ignoreCase = true) ->
            "Identified the real file type from its contents"
        technicalCheck.contains("extension", ignoreCase = true) ->
            "Checked for file extension and MIME type mismatches"
        else -> technicalCheck
    }
}
