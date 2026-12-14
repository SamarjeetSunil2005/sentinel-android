package com.example.sentinel.engine.file

import com.example.sentinel.engine.common.LimitHit
import com.example.sentinel.engine.model.LimitKind
import java.nio.charset.StandardCharsets

/**
 * Pure-Kotlin bounded parser for Android Binary XML (AXML) AndroidManifest.xml files.
 *
 * Security invariants:
 * - Never executes, loads, or instantiates any Android runtime classes (zero android.* imports).
 * - Enforces strict byte-size, string-pool, chunk-count, element-depth, and output-list caps.
 * - Handles malformed, truncated, or adversarial AXML gracefully without uncaught exceptions.
 */
object BinaryXmlManifestParser {

    const val MAX_MANIFEST_BYTES = 4 * 1024 * 1024 // 4 MiB
    const val MAX_STRING_POOL_ENTRIES = 65_536
    const val MAX_CHUNKS = 50_000
    const val MAX_NESTING_DEPTH = 64
    const val MAX_PERMISSIONS = 512
    const val MAX_COMPONENTS = 512
    const val MAX_INTENT_ACTIONS = 256

    private const val RES_XML_TYPE = 0x0003
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_RESOURCE_MAP_TYPE = 0x0180
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_END_ELEMENT_TYPE = 0x0103

    private const val STRING_POOL_UTF8_FLAG = 0x00000100

    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12

    // Standard Android framework resource IDs (android.R.attr.*)
    private const val ATTR_LABEL = 0x01010001
    private const val ATTR_NAME = 0x01010003
    private const val ATTR_PERMISSION = 0x01010006
    private const val ATTR_SHARED_USER_ID = 0x0101000b
    private const val ATTR_DEBUGGABLE = 0x0101000f
    private const val ATTR_EXPORTED = 0x01010010
    private const val ATTR_MIN_SDK_VERSION = 0x0101020c
    private const val ATTR_VERSION_CODE = 0x0101021b
    private const val ATTR_VERSION_NAME = 0x0101021c
    private const val ATTR_TARGET_SDK_VERSION = 0x01010270
    private const val ATTR_TEST_ONLY = 0x01010272
    private const val ATTR_ALLOW_BACKUP = 0x01010280
    private const val ATTR_USES_CLEARTEXT_TRAFFIC = 0x010104ec

    sealed interface ParseResult {
        data class Success(
            val manifest: ApkManifestSummary,
            val stringPoolSamples: List<String>,
            val limitsHit: List<LimitHit>
        ) : ParseResult

        data class Failure(
            val code: String,
            val reason: String
        ) : ParseResult
    }

    fun parse(bytes: ByteArray): ParseResult {
        if (bytes.size < 8) {
            return ParseResult.Failure("AXML_TOO_SMALL", "Binary manifest is shorter than an 8-byte AXML header.")
        }
        if (bytes.size > MAX_MANIFEST_BYTES) {
            return ParseResult.Failure(
                "AXML_SIZE_LIMIT_EXCEEDED",
                "Binary manifest (${bytes.size} bytes) exceeds the $MAX_MANIFEST_BYTES-byte safety cap."
            )
        }

        val rootType = readUInt16LE(bytes, 0)
        val rootHeaderSize = readUInt16LE(bytes, 2)
        val rootChunkSize = readUInt32LE(bytes, 4)
        if (rootType != RES_XML_TYPE || rootHeaderSize < 8 || rootHeaderSize > bytes.size) {
            return ParseResult.Failure("AXML_INVALID_HEADER", "AndroidManifest.xml does not start with a valid AXML XML chunk header.")
        }

        val effectiveEnd = minOf(bytes.size.toLong(), rootChunkSize).toInt()
        if (effectiveEnd < rootHeaderSize) {
            return ParseResult.Failure("AXML_TRUNCATED_HEADER", "AXML chunk size is smaller than its header.")
        }

        val limitsHit = mutableListOf<LimitHit>()
        var stringPool: List<String> = emptyList()
        var resourceIds = IntArray(0)

        var packageName: String? = null
        var versionCode: Long? = null
        var versionName: String? = null
        var minSdkVersion: Int? = null
        var targetSdkVersion: Int? = null
        var applicationLabel: String? = null
        var sharedUserId: String? = null
        var debuggable = false
        var testOnly = false
        var allowBackup: Boolean? = null
        var usesCleartextTraffic: Boolean? = null

        val permissions = linkedSetOf<String>()
        val components = mutableListOf<ApkComponentInfo>()
        val intentActions = linkedSetOf<String>()

        data class PendingComponent(
            val kind: ApkComponentKind,
            val name: String,
            val explicitExported: Boolean?,
            val permission: String?,
            val depth: Int,
            var hasIntentFilter: Boolean = false
        )

        val tagStack = ArrayDeque<String>()
        var currentComponent: PendingComponent? = null
        var insideIntentFilter = false

        var offset = rootHeaderSize
        var chunksParsed = 0

        while (offset + 8 <= effectiveEnd) {
            if (chunksParsed >= MAX_CHUNKS) {
                limitsHit += LimitHit(
                    kind = LimitKind.ENTRIES,
                    limit = MAX_CHUNKS.toLong(),
                    observed = chunksParsed.toLong(),
                    stage = "AXML_CHUNKS"
                )
                break
            }
            chunksParsed++

            val chunkType = readUInt16LE(bytes, offset)
            val chunkHeaderSize = readUInt16LE(bytes, offset + 2)
            val chunkSizeLong = readUInt32LE(bytes, offset + 4)
            if (chunkSizeLong < 8L || chunkHeaderSize < 8 || chunkHeaderSize > chunkSizeLong) {
                return ParseResult.Failure("AXML_CORRUPT_CHUNK", "Encountered a malformed AXML chunk at offset $offset.")
            }
            val nextOffsetLong = offset.toLong() + chunkSizeLong
            if (nextOffsetLong > effectiveEnd.toLong()) {
                return ParseResult.Failure("AXML_TRUNCATED_CHUNK", "AXML chunk at offset $offset extends past manifest bounds.")
            }
            val chunkSize = chunkSizeLong.toInt()

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    val decoded = parseStringPool(bytes, offset, chunkHeaderSize, chunkSize, limitsHit)
                        ?: return ParseResult.Failure("AXML_CORRUPT_STRING_POOL", "Failed to decode AXML string pool.")
                    stringPool = decoded
                }

                RES_XML_RESOURCE_MAP_TYPE -> {
                    val dataBytes = chunkSize - chunkHeaderSize
                    val count = (dataBytes / 4).coerceAtMost(MAX_STRING_POOL_ENTRIES)
                    val ids = IntArray(count)
                    var pos = offset + chunkHeaderSize
                    for (i in 0 until count) {
                        ids[i] = readInt32LE(bytes, pos)
                        pos += 4
                    }
                    resourceIds = ids
                }

                RES_XML_START_ELEMENT_TYPE -> {
                    if (tagStack.size >= MAX_NESTING_DEPTH) {
                        limitsHit += LimitHit(
                            kind = LimitKind.DEPTH,
                            limit = MAX_NESTING_DEPTH.toLong(),
                            observed = (tagStack.size + 1).toLong(),
                            stage = "AXML_NESTING"
                        )
                        offset = nextOffsetLong.toInt()
                        continue
                    }
                    val bodyStart = offset + chunkHeaderSize
                    if (bodyStart + 20 > offset + chunkSize) {
                        return ParseResult.Failure("AXML_CORRUPT_ELEMENT", "Truncated START_ELEMENT chunk at offset $offset.")
                    }
                    val nameIdx = readInt32LE(bytes, bodyStart + 4)
                    val attrStart = readUInt16LE(bytes, bodyStart + 8)
                    val attrSize = readUInt16LE(bytes, bodyStart + 10)
                    val attrCount = readUInt16LE(bytes, bodyStart + 12)
                    val tagName = stringAt(stringPool, nameIdx) ?: ""
                    tagStack.addLast(tagName)

                    val attrs = mutableListOf<ParsedAttr>()
                    if (attrSize >= 20 && attrCount > 0) {
                        var attrPos = bodyStart + attrStart
                        val cappedAttrs = minOf(attrCount, 256)
                        for (i in 0 until cappedAttrs) {
                            if (attrPos + 20 > offset + chunkSize) break
                            val attrNameIdx = readInt32LE(bytes, attrPos + 4)
                            val rawValueIdx = readInt32LE(bytes, attrPos + 8)
                            val valueType = bytes[attrPos + 15].toInt() and 0xFF
                            val valueData = readInt32LE(bytes, attrPos + 16)
                            val attrName = stringAt(stringPool, attrNameIdx).orEmpty()
                            val resId = if (attrNameIdx in resourceIds.indices) resourceIds[attrNameIdx] else 0
                            val strVal = when {
                                valueType == TYPE_STRING -> stringAt(stringPool, valueData)
                                rawValueIdx >= 0 -> stringAt(stringPool, rawValueIdx)
                                else -> null
                            }
                            attrs += ParsedAttr(
                                name = attrName,
                                resId = resId,
                                valueType = valueType,
                                valueData = valueData,
                                stringValue = strVal
                            )
                            attrPos += attrSize
                        }
                    }

                    when (tagName) {
                        "manifest" -> {
                            packageName = attrs.findString(0, "package") ?: packageName
                            versionCode = attrs.findInt(ATTR_VERSION_CODE, "versionCode")?.toLong() ?: versionCode
                            versionName = attrs.findString(ATTR_VERSION_NAME, "versionName") ?: versionName
                            sharedUserId = attrs.findString(ATTR_SHARED_USER_ID, "sharedUserId") ?: sharedUserId
                        }

                        "uses-sdk" -> {
                            minSdkVersion = attrs.findInt(ATTR_MIN_SDK_VERSION, "minSdkVersion") ?: minSdkVersion
                            targetSdkVersion = attrs.findInt(ATTR_TARGET_SDK_VERSION, "targetSdkVersion") ?: targetSdkVersion
                        }

                        "uses-permission", "uses-permission-sdk-23" -> {
                            val perm = attrs.findString(ATTR_NAME, "name")?.trim()
                            if (!perm.isNullOrEmpty()) {
                                if (permissions.size < MAX_PERMISSIONS) {
                                    permissions += perm
                                } else if (limitsHit.none { it.stage == "AXML_PERMISSIONS" }) {
                                    limitsHit += LimitHit(
                                        kind = LimitKind.ENTRIES,
                                        limit = MAX_PERMISSIONS.toLong(),
                                        observed = MAX_PERMISSIONS.toLong() + 1L,
                                        stage = "AXML_PERMISSIONS"
                                    )
                                }
                            }
                        }

                        "application" -> {
                            attrs.findString(ATTR_LABEL, "label")?.let { applicationLabel = it }
                            attrs.findBoolean(ATTR_DEBUGGABLE, "debuggable")?.let { debuggable = it }
                            attrs.findBoolean(ATTR_TEST_ONLY, "testOnly")?.let { testOnly = it }
                            attrs.findBoolean(ATTR_ALLOW_BACKUP, "allowBackup")?.let { allowBackup = it }
                            attrs.findBoolean(ATTR_USES_CLEARTEXT_TRAFFIC, "usesCleartextTraffic")?.let {
                                usesCleartextTraffic = it
                            }
                        }

                        "activity", "activity-alias", "service", "receiver", "provider" -> {
                            val kind = when (tagName) {
                                "service" -> ApkComponentKind.SERVICE
                                "receiver" -> ApkComponentKind.RECEIVER
                                "provider" -> ApkComponentKind.PROVIDER
                                else -> ApkComponentKind.ACTIVITY
                            }
                            val rawName = attrs.findString(ATTR_NAME, "name")?.trim().orEmpty()
                            val resolvedName = normalizeComponentName(packageName, rawName)
                            currentComponent = PendingComponent(
                                kind = kind,
                                name = resolvedName.ifBlank { "<unnamed $tagName>" },
                                explicitExported = attrs.findBoolean(ATTR_EXPORTED, "exported"),
                                permission = attrs.findString(ATTR_PERMISSION, "permission")?.trim()?.takeIf { it.isNotEmpty() },
                                depth = tagStack.size
                            )
                        }

                        "intent-filter" -> {
                            insideIntentFilter = true
                            currentComponent?.hasIntentFilter = true
                        }

                        "action" -> {
                            if (insideIntentFilter) {
                                val action = attrs.findString(ATTR_NAME, "name")?.trim()
                                if (!action.isNullOrEmpty() && intentActions.size < MAX_INTENT_ACTIONS) {
                                    intentActions += action
                                }
                            }
                        }
                    }
                }

                RES_XML_END_ELEMENT_TYPE -> {
                    val popped = if (tagStack.isNotEmpty()) tagStack.removeLast() else ""
                    if (popped == "intent-filter") {
                        insideIntentFilter = false
                    }
                    val active = currentComponent
                    if (active != null && tagStack.size < active.depth) {
                        if (components.size < MAX_COMPONENTS) {
                            val implicitlyExported = active.explicitExported == null && active.hasIntentFilter
                            val effectiveExported = active.explicitExported ?: implicitlyExported
                            components += ApkComponentInfo(
                                kind = active.kind,
                                name = active.name,
                                exported = effectiveExported,
                                explicitlyExported = active.explicitExported,
                                hasIntentFilter = active.hasIntentFilter,
                                permission = active.permission
                            )
                        } else if (limitsHit.none { it.stage == "AXML_COMPONENTS" }) {
                            limitsHit += LimitHit(
                                kind = LimitKind.ENTRIES,
                                limit = MAX_COMPONENTS.toLong(),
                                observed = MAX_COMPONENTS.toLong() + 1L,
                                stage = "AXML_COMPONENTS"
                            )
                        }
                        currentComponent = null
                    }
                }
            }

            offset = nextOffsetLong.toInt()
        }

        if (packageName.isNullOrBlank() && permissions.isEmpty() && components.isEmpty()) {
            return ParseResult.Failure(
                "AXML_NO_MANIFEST_ROOT",
                "Parsed AXML chunks but did not find a valid <manifest> package declaration."
            )
        }

        val summary = ApkManifestSummary(
            packageName = packageName,
            versionCode = versionCode,
            versionName = versionName,
            minSdkVersion = minSdkVersion,
            targetSdkVersion = targetSdkVersion,
            applicationLabel = applicationLabel,
            sharedUserId = sharedUserId,
            debuggable = debuggable,
            testOnly = testOnly,
            allowBackup = allowBackup,
            usesCleartextTraffic = usesCleartextTraffic,
            requestedPermissions = permissions.toList(),
            components = components.toList(),
            intentFilterActions = intentActions.toList()
        )

        return ParseResult.Success(
            manifest = summary,
            stringPoolSamples = stringPool.take(4096),
            limitsHit = limitsHit
        )
    }

    private data class ParsedAttr(
        val name: String,
        val resId: Int,
        val valueType: Int,
        val valueData: Int,
        val stringValue: String?
    )

    private fun List<ParsedAttr>.findAttr(resId: Int, fallbackName: String): ParsedAttr? {
        if (resId != 0) {
            firstOrNull { it.resId == resId }?.let { return it }
        }
        return firstOrNull { it.name == fallbackName }
    }

    private fun List<ParsedAttr>.findString(resId: Int, fallbackName: String): String? {
        val attr = findAttr(resId, fallbackName) ?: return null
        return attr.stringValue ?: when (attr.valueType) {
            TYPE_INT_DEC -> attr.valueData.toString()
            TYPE_INT_HEX -> "0x${attr.valueData.toUInt().toString(16)}"
            TYPE_INT_BOOLEAN -> if (attr.valueData != 0) "true" else "false"
            else -> null
        }
    }

    private fun List<ParsedAttr>.findInt(resId: Int, fallbackName: String): Int? {
        val attr = findAttr(resId, fallbackName) ?: return null
        return when (attr.valueType) {
            TYPE_INT_DEC, TYPE_INT_HEX -> attr.valueData
            TYPE_STRING -> attr.stringValue?.toIntOrNull()
            TYPE_REFERENCE -> null
            else -> attr.stringValue?.toIntOrNull()
        }
    }

    private fun List<ParsedAttr>.findBoolean(resId: Int, fallbackName: String): Boolean? {
        val attr = findAttr(resId, fallbackName) ?: return null
        return when (attr.valueType) {
            TYPE_INT_BOOLEAN, TYPE_INT_DEC, TYPE_INT_HEX -> attr.valueData != 0
            TYPE_STRING -> attr.stringValue?.lowercase()?.let {
                when (it) {
                    "true", "1" -> true
                    "false", "0" -> false
                    else -> null
                }
            }
            else -> null
        }
    }

    private fun normalizeComponentName(packageName: String?, rawName: String): String {
        if (rawName.isBlank()) return ""
        if (packageName.isNullOrBlank()) return rawName
        return when {
            rawName.startsWith(".") -> "$packageName$rawName"
            !rawName.contains('.') -> "$packageName.$rawName"
            else -> rawName
        }
    }

    private fun parseStringPool(
        bytes: ByteArray,
        chunkOffset: Int,
        chunkHeaderSize: Int,
        chunkSize: Int,
        limitsHit: MutableList<LimitHit>
    ): List<String>? {
        if (chunkHeaderSize < 28 || chunkOffset + 28 > bytes.size) return null
        val stringCountRaw = readUInt32LE(bytes, chunkOffset + 8)
        val flags = readUInt32LE(bytes, chunkOffset + 16).toInt()
        val stringsStart = readUInt32LE(bytes, chunkOffset + 20)
        val isUtf8 = (flags and STRING_POOL_UTF8_FLAG) != 0

        if (stringCountRaw > MAX_STRING_POOL_ENTRIES.toLong()) {
            limitsHit += LimitHit(
                kind = LimitKind.ENTRIES,
                limit = MAX_STRING_POOL_ENTRIES.toLong(),
                observed = stringCountRaw,
                stage = "AXML_STRING_POOL"
            )
        }
        val stringCount = minOf(stringCountRaw, MAX_STRING_POOL_ENTRIES.toLong()).toInt()
        val offsetsStart = chunkOffset + chunkHeaderSize
        val dataBase = chunkOffset + stringsStart.toInt()
        val chunkEnd = chunkOffset + chunkSize

        if (offsetsStart.toLong() + stringCount.toLong() * 4L > chunkEnd.toLong()) return null
        if (stringCount > 0 && (dataBase < offsetsStart || dataBase > chunkEnd)) return null

        val result = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val relOffset = readUInt32LE(bytes, offsetsStart + i * 4)
            val strPosLong = dataBase.toLong() + relOffset
            if (strPosLong < dataBase.toLong() || strPosLong >= chunkEnd.toLong()) {
                result.add("")
                continue
            }
            val strPos = strPosLong.toInt()
            val decoded = if (isUtf8) {
                decodeUtf8PoolString(bytes, strPos, chunkEnd)
            } else {
                decodeUtf16PoolString(bytes, strPos, chunkEnd)
            }
            result.add(decoded)
        }
        return result
    }

    private fun decodeUtf8PoolString(bytes: ByteArray, start: Int, limit: Int): String {
        var pos = start
        if (pos >= limit) return ""
        // Skip UTF-16 character length (1 or 2 bytes)
        val firstCharLen = bytes[pos].toInt() and 0xFF
        pos += if ((firstCharLen and 0x80) != 0) 2 else 1
        if (pos >= limit) return ""
        // Read UTF-8 byte length (1 or 2 bytes)
        val b0 = bytes[pos].toInt() and 0xFF
        val byteLen = if ((b0 and 0x80) != 0) {
            if (pos + 1 >= limit) return ""
            val b1 = bytes[pos + 1].toInt() and 0xFF
            pos += 2
            ((b0 and 0x7F) shl 8) or b1
        } else {
            pos += 1
            b0
        }
        val safeLen = byteLen.coerceIn(0, (limit - pos).coerceAtMost(4096))
        if (safeLen <= 0) return ""
        return String(bytes, pos, safeLen, StandardCharsets.UTF_8)
    }

    private fun decodeUtf16PoolString(bytes: ByteArray, start: Int, limit: Int): String {
        var pos = start
        if (pos + 2 > limit) return ""
        val first = readUInt16LE(bytes, pos)
        val charLen = if ((first and 0x8000) != 0) {
            if (pos + 4 > limit) return ""
            val second = readUInt16LE(bytes, pos + 2)
            pos += 4
            ((first and 0x7FFF) shl 16) or second
        } else {
            pos += 2
            first
        }
        val maxChars = ((limit - pos) / 2).coerceAtMost(4096)
        val safeChars = charLen.coerceIn(0, maxChars)
        if (safeChars <= 0) return ""
        return String(bytes, pos, safeChars * 2, StandardCharsets.UTF_16LE)
    }

    private fun stringAt(pool: List<String>, index: Int): String? =
        if (index in pool.indices) pool[index] else null

    private fun readUInt16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readInt32LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            ((buf[offset + 2].toInt() and 0xFF) shl 16) or
            ((buf[offset + 3].toInt() and 0xFF) shl 24)

    private fun readUInt32LE(buf: ByteArray, offset: Int): Long =
        readInt32LE(buf, offset).toLong() and 0xFFFFFFFFL
}
