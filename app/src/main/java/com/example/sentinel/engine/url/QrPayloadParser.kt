package com.example.sentinel.engine.url

enum class QrPayloadType(val displayName: String) {
    URL("Web link"),
    WIFI("Wi-Fi network setup"),
    EMAIL("Email message"),
    PHONE("Phone number"),
    SMS("Text message (SMS)"),
    VCARD("Contact card (vCard)"),
    GEO("Map location"),
    PLAIN_TEXT("Plain text")
}

data class QrPayloadInspection(
    val type: QrPayloadType,
    val rawPayload: String,
    val summary: String,
    val fields: Map<String, String>,
    val safetyGuidance: String,
    val embeddedUrl: String? = null
)

/**
 * Pure-Kotlin QR payload inspector.
 *
 * Security invariants:
 * - Never executes or launches any QR action automatically.
 * - Masks sensitive fields such as Wi-Fi passwords in default display.
 * - Never classifies a QR payload as phishing solely because of its payload type.
 */
object QrPayloadParser {

    const val MAX_QR_PAYLOAD_LENGTH = 4096
    private val WIFI_PASSWORD_TOKEN_REGEX = Regex("(?i)(^|;)P:[^;]*")

    fun inspect(rawPayload: String): QrPayloadInspection {
        val rawTrimmed = rawPayload.trim()
        val wasTruncated = rawTrimmed.length > MAX_QR_PAYLOAD_LENGTH
        val trimmed = if (wasTruncated) rawTrimmed.take(MAX_QR_PAYLOAD_LENGTH) else rawTrimmed
        val lower = trimmed.lowercase()

        val result = when {
            lower.startsWith("http://") || lower.startsWith("https://") -> QrPayloadInspection(
                type = QrPayloadType.URL,
                rawPayload = trimmed,
                summary = "Contains a web link",
                fields = mapOf("Web address" to trimmed.take(200)),
                safetyGuidance = "Sentinel can inspect this link offline before you decide whether to open it.",
                embeddedUrl = trimmed
            )

            lower.startsWith("wifi:") -> parseWifi(trimmed)
            lower.startsWith("mailto:") || lower.startsWith("matmsg:") -> parseEmail(trimmed)
            lower.startsWith("tel:") -> parsePhone(trimmed)
            lower.startsWith("sms:") || lower.startsWith("smsto:") -> parseSms(trimmed)
            trimmed.startsWith("BEGIN:VCARD", ignoreCase = true) -> parseVCard(trimmed)
            lower.startsWith("geo:") -> parseGeo(trimmed)
            else -> QrPayloadInspection(
                type = QrPayloadType.PLAIN_TEXT,
                rawPayload = trimmed,
                summary = "Contains plain text (${trimmed.length} characters)",
                fields = mapOf("Text preview" to trimmed.take(240)),
                safetyGuidance = "This QR code contains plain text and does not trigger an automatic action."
            )
        }
        return if (wasTruncated) {
            result.copy(
                fields = result.fields + ("Payload limit" to "Truncated to $MAX_QR_PAYLOAD_LENGTH characters for safety")
            )
        } else {
            result
        }
    }

    private fun parseWifi(raw: String): QrPayloadInspection {
        val body = raw.substring(5)
        val tokens = body.split(';').filter { it.contains(':') }
        val map = tokens.associate {
            it.substringBefore(':').uppercase() to it.substringAfter(':')
        }
        val ssid = map["S"].orEmpty().ifBlank { "Unnamed network" }
        val security = map["T"].orEmpty().ifBlank { "Open / unspecified" }
        val hasPassword = !map["P"].isNullOrBlank()
        val hidden = map["H"].equals("true", ignoreCase = true)
        val redactedBody = WIFI_PASSWORD_TOKEN_REGEX.replace(body) { match ->
            "${match.groupValues[1]}P:<redacted>"
        }
        val redactedRaw = "WIFI:$redactedBody"
        val fields = linkedMapOf(
            "Network name (SSID)" to ssid,
            "Security type" to security,
            "Password" to if (hasPassword) "Included (hidden for privacy)" else "None",
            "Hidden network" to if (hidden) "Yes" else "No"
        )
        return QrPayloadInspection(
            type = QrPayloadType.WIFI,
            rawPayload = redactedRaw,
            summary = "Wi-Fi configuration for '$ssid'",
            fields = fields,
            safetyGuidance = "Only join Wi-Fi networks you recognize. Sentinel does not connect to networks automatically."
        )
    }

    private fun parseEmail(raw: String): QrPayloadInspection {
        val fields = linkedMapOf<String, String>()
        if (raw.startsWith("mailto:", ignoreCase = true)) {
            val rest = raw.substring(7)
            val address = rest.substringBefore('?')
            fields["Recipient"] = address.ifBlank { "Unspecified" }
            val query = rest.substringAfter('?', "")
            if (query.isNotBlank()) {
                query.split('&').forEach { kv ->
                    val k = kv.substringBefore('=').lowercase()
                    val v = kv.substringAfter('=', "")
                    if (k == "subject" && v.isNotBlank()) fields["Subject"] = v.take(120)
                }
            }
        } else {
            val body = raw.substring(7)
            body.split(';').forEach { part ->
                val k = part.substringBefore(':').uppercase()
                val v = part.substringAfter(':', "")
                when (k) {
                    "TO" -> if (v.isNotBlank()) fields["Recipient"] = v
                    "SUB" -> if (v.isNotBlank()) fields["Subject"] = v.take(120)
                }
            }
        }
        return QrPayloadInspection(
            type = QrPayloadType.EMAIL,
            rawPayload = raw,
            summary = "Email draft to ${fields["Recipient"] ?: "recipient"}",
            fields = fields,
            safetyGuidance = "Verify the recipient address before sending any personal details."
        )
    }

    private fun parsePhone(raw: String): QrPayloadInspection {
        val number = raw.substring(4).trim()
        return QrPayloadInspection(
            type = QrPayloadType.PHONE,
            rawPayload = raw,
            summary = "Phone dial request for $number",
            fields = mapOf("Phone number" to number),
            safetyGuidance = "Confirm the phone number belongs to a trusted contact or business before calling."
        )
    }

    private fun parseSms(raw: String): QrPayloadInspection {
        val body = if (raw.startsWith("smsto:", ignoreCase = true)) raw.substring(6) else raw.substring(4)
        val recipient = body.substringBefore(':')
        val message = body.substringAfter(':', "").take(140)
        val fields = linkedMapOf("Recipient" to recipient.ifBlank { "Unspecified" })
        if (message.isNotBlank()) fields["Message preview"] = message
        return QrPayloadInspection(
            type = QrPayloadType.SMS,
            rawPayload = raw,
            summary = "SMS draft to ${recipient.ifBlank { "unspecified number" }}",
            fields = fields,
            safetyGuidance = "Never send verification codes or paid short-code messages from unknown QR codes."
        )
    }

    private fun parseVCard(raw: String): QrPayloadInspection {
        val fields = linkedMapOf<String, String>()
        raw.lines().forEach { line ->
            val trimmedLine = line.trim()
            when {
                trimmedLine.startsWith("FN:", ignoreCase = true) ->
                    fields["Name"] = trimmedLine.substringAfter(':').trim()
                trimmedLine.startsWith("ORG:", ignoreCase = true) ->
                    fields["Organization"] = trimmedLine.substringAfter(':').trim()
                trimmedLine.startsWith("TEL", ignoreCase = true) && trimmedLine.contains(':') ->
                    fields.putIfAbsent("Phone", trimmedLine.substringAfter(':').trim())
                trimmedLine.startsWith("EMAIL", ignoreCase = true) && trimmedLine.contains(':') ->
                    fields.putIfAbsent("Email", trimmedLine.substringAfter(':').trim())
                trimmedLine.startsWith("URL:", ignoreCase = true) ->
                    fields["Website"] = trimmedLine.substringAfter(':').trim()
            }
        }
        return QrPayloadInspection(
            type = QrPayloadType.VCARD,
            rawPayload = raw,
            summary = "Contact card for ${fields["Name"] ?: "unnamed contact"}",
            fields = fields.ifEmpty { mapOf("Content" to "vCard contact entry") },
            safetyGuidance = "Review contact details before saving them to your address book.",
            embeddedUrl = fields["Website"]?.takeIf {
                it.startsWith("http://", ignoreCase = true) || it.startsWith("https://", ignoreCase = true)
            }
        )
    }

    private fun parseGeo(raw: String): QrPayloadInspection {
        val coords = raw.substring(4).substringBefore('?')
        return QrPayloadInspection(
            type = QrPayloadType.GEO,
            rawPayload = raw,
            summary = "Geographic coordinates ($coords)",
            fields = mapOf("Coordinates" to coords),
            safetyGuidance = "Contains map coordinates only; no web link is opened automatically."
        )
    }
}
