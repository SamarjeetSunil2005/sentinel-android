package com.example.sentinel.engine.file

/**
 * Canonical content-based file types identified from magic bytes (never trusting extensions).
 */
enum class FileType(
    val displayName: String,
    val family: String,
    val expectedExtensions: Set<String>,
    val expectedMimePrefixes: Set<String>
) {
    EMPTY(
        displayName = "Empty File (0 bytes)",
        family = "EMPTY",
        expectedExtensions = emptySet(),
        expectedMimePrefixes = emptySet()
    ),
    APK_ARCHIVE(
        displayName = "Android Package (APK / ZIP container)",
        family = "ARCHIVE",
        expectedExtensions = setOf("apk", "xapk", "apks", "zip"),
        expectedMimePrefixes = setOf("application/vnd.android.package-archive", "application/zip")
    ),
    ZIP(
        displayName = "ZIP Archive",
        family = "ARCHIVE",
        expectedExtensions = setOf("zip", "jar", "apk", "docx", "xlsx", "pptx", "odt", "ods", "epub"),
        expectedMimePrefixes = setOf(
            "application/zip",
            "application/x-zip-compressed",
            "application/java-archive",
            "application/vnd.android.package-archive",
            "application/vnd.openxmlformats-officedocument"
        )
    ),
    PDF(
        displayName = "PDF Document",
        family = "DOCUMENT",
        expectedExtensions = setOf("pdf"),
        expectedMimePrefixes = setOf("application/pdf")
    ),
    PNG(
        displayName = "PNG Image",
        family = "IMAGE",
        expectedExtensions = setOf("png"),
        expectedMimePrefixes = setOf("image/png")
    ),
    JPEG(
        displayName = "JPEG Image",
        family = "IMAGE",
        expectedExtensions = setOf("jpg", "jpeg", "jfif"),
        expectedMimePrefixes = setOf("image/jpeg")
    ),
    WEBP(
        displayName = "WebP Image",
        family = "IMAGE",
        expectedExtensions = setOf("webp"),
        expectedMimePrefixes = setOf("image/webp")
    ),
    GIF(
        displayName = "GIF Image",
        family = "IMAGE",
        expectedExtensions = setOf("gif"),
        expectedMimePrefixes = setOf("image/gif")
    ),
    ELF(
        displayName = "ELF Binary (Linux / Android Native)",
        family = "EXECUTABLE",
        expectedExtensions = setOf("so", "elf", "o", "bin", ""),
        expectedMimePrefixes = setOf("application/x-elf", "application/x-sharedlib", "application/octet-stream")
    ),
    PE(
        displayName = "Windows PE Executable / DLL",
        family = "EXECUTABLE",
        expectedExtensions = setOf("exe", "dll", "sys", "scr", "ocx"),
        expectedMimePrefixes = setOf("application/x-msdownload", "application/vnd.microsoft.portable-executable", "application/octet-stream")
    ),
    GZIP(
        displayName = "GZIP Compressed Stream",
        family = "ARCHIVE",
        expectedExtensions = setOf("gz", "tgz", "gzip"),
        expectedMimePrefixes = setOf("application/gzip", "application/x-gzip")
    ),
    TAR(
        displayName = "POSIX TAR Archive",
        family = "ARCHIVE",
        expectedExtensions = setOf("tar"),
        expectedMimePrefixes = setOf("application/x-tar")
    ),
    OLE_CFB(
        displayName = "OLE2 Compound Binary (Legacy Office / MSI)",
        family = "DOCUMENT",
        expectedExtensions = setOf("doc", "xls", "ppt", "msi", "msg"),
        expectedMimePrefixes = setOf("application/msword", "application/vnd.ms-excel", "application/vnd.ms-powerpoint", "application/x-ole-storage")
    ),
    SEVEN_Z(
        displayName = "7-Zip Archive",
        family = "ARCHIVE",
        expectedExtensions = setOf("7z"),
        expectedMimePrefixes = setOf("application/x-7z-compressed")
    ),
    RAR(
        displayName = "RAR Archive",
        family = "ARCHIVE",
        expectedExtensions = setOf("rar"),
        expectedMimePrefixes = setOf("application/vnd.rar", "application/x-rar-compressed")
    ),
    MP3(
        displayName = "MP3 Audio (ID3)",
        family = "MEDIA",
        expectedExtensions = setOf("mp3"),
        expectedMimePrefixes = setOf("audio/mpeg", "audio/mp3")
    ),
    MP4(
        displayName = "ISO Base Media / MP4",
        family = "MEDIA",
        expectedExtensions = setOf("mp4", "m4a", "m4v", "mov", "3gp"),
        expectedMimePrefixes = setOf("video/mp4", "audio/mp4", "video/quicktime")
    ),
    TEXT_UTF8(
        displayName = "Plain Text / UTF-8",
        family = "TEXT",
        expectedExtensions = setOf("txt", "log", "json", "xml", "csv", "md", "yaml", "yml", "ini", "cfg", "sh", "py", "js", "kt", "java", "html", "htm", "css"),
        expectedMimePrefixes = setOf("text/", "application/json", "application/xml")
    ),
    TEXT_UTF16(
        displayName = "Plain Text / UTF-16 (BOM)",
        family = "TEXT",
        expectedExtensions = setOf("txt", "log", "xml", "csv", "reg", "inf"),
        expectedMimePrefixes = setOf("text/")
    ),
    UNKNOWN_BINARY(
        displayName = "Unidentified Binary Data",
        family = "BINARY",
        expectedExtensions = emptySet(),
        expectedMimePrefixes = emptySet()
    )
}

data class FileTypeDetection(
    val detectedType: FileType,
    val signatureLabel: String,
    val magicHexPreview: String,
    val confidence: com.example.sentinel.engine.model.Confidence
)
