package com.example.sentinel.engine.common

/**
 * Pure Kotlin deterministic RFC-8259 JSON encoder for structured Room JSON columns
 * and bounded report export without requiring Android org.json or extra compiler plugins.
 */
object CanonicalJson {

    fun encodeObject(fields: Map<String, Any?>): String {
        val sb = StringBuilder()
        writeObject(sb, fields)
        return sb.toString()
    }

    /**
     * Deterministic sorted-key JSON object encoding suitable for tamper-evident hash chains.
     */
    fun encodeCanonicalObject(fields: Map<String, Any?>): String {
        val sorted = LinkedHashMap<String, Any?>()
        for (key in fields.keys.sorted()) {
            sorted[key] = fields[key]
        }
        return encodeObject(sorted)
    }

    fun encodeArray(items: List<Any?>): String {
        val sb = StringBuilder()
        writeArray(sb, items)
        return sb.toString()
    }

    /**
     * Decodes a flat JSON object mapping string keys to Long values (e.g. stage_timings_json).
     * Returns an empty map for empty/malformed input without throwing.
     */
    fun decodeLongMap(json: String?): Map<String, Long> {
        if (json.isNullOrBlank()) return emptyMap()
        val trimmed = json.trim()
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) return emptyMap()
        val inner = trimmed.substring(1, trimmed.length - 1).trim()
        if (inner.isEmpty()) return emptyMap()

        val result = LinkedHashMap<String, Long>()
        val pairRegex = Regex("\"((?:\\\\.|[^\"\\\\])*)\"\\s*:\\s*(-?\\d+)")
        for (match in pairRegex.findAll(inner)) {
            val rawKey = match.groupValues[1]
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
            val value = match.groupValues[2].toLongOrNull() ?: continue
            result[rawKey] = value
        }
        return result
    }

    private fun writeValue(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Int, is Long, is Short, is Byte -> sb.append(value.toString())
            is Double -> if (value.isFinite()) sb.append(value.toString()) else sb.append("null")
            is Float -> if (value.isFinite()) sb.append(value.toString()) else sb.append("null")
            is String -> writeString(sb, value)
            is Map<*, *> -> {
                val mapped = LinkedHashMap<String, Any?>()
                for ((k, v) in value) {
                    if (k != null) mapped[k.toString()] = v
                }
                writeObject(sb, mapped)
            }
            is Iterable<*> -> writeArray(sb, value.toList())
            else -> writeString(sb, value.toString())
        }
    }

    private fun writeObject(sb: StringBuilder, fields: Map<String, Any?>) {
        sb.append('{')
        var first = true
        for ((key, value) in fields) {
            if (!first) sb.append(',')
            first = false
            writeString(sb, key)
            sb.append(':')
            writeValue(sb, value)
        }
        sb.append('}')
    }

    private fun writeArray(sb: StringBuilder, items: List<Any?>) {
        sb.append('[')
        for (i in items.indices) {
            if (i > 0) sb.append(',')
            writeValue(sb, items[i])
        }
        sb.append(']')
    }

    private fun writeString(sb: StringBuilder, text: String) {
        sb.append('"')
        for (ch in text) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u")
                        sb.append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
    }
}
