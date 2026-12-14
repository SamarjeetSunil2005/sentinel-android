package com.example.sentinel.platform.capability

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import com.example.sentinel.domain.platform.CapabilityInspector
import com.example.sentinel.engine.model.CapabilityState
import com.example.sentinel.engine.model.CapabilityStatus
import com.example.sentinel.engine.model.SourceModule

/**
 * Honest runtime capability inspector (Audit C-01, C-02, C-03, C-04 compliant).
 * Never fabricates observability for ADB, Developer Options, or Storage Encryption.
 */
class AndroidCapabilityInspector(
    private val context: Context
) : CapabilityInspector {

    override fun inspectCurrentCapabilities(): List<CapabilityStatus> {
        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val screenLockStatus = if (keyguardManager != null) {
            val isSecure = keyguardManager.isDeviceSecure
            CapabilityStatus(
                id = "posture_screen_lock",
                title = "Screen Lock (KeyguardManager)",
                module = SourceModule.DEVICE,
                state = CapabilityState.AVAILABLE,
                detail = if (isSecure) "Device reports a secure screen lock." else "Device reports no secure screen lock."
            )
        } else {
            CapabilityStatus(
                id = "posture_screen_lock",
                title = "Screen Lock",
                module = SourceModule.DEVICE,
                state = CapabilityState.UNOBSERVABLE,
                detail = "KeyguardManager service unavailable."
            )
        }

        val patchLevel = Build.VERSION.SECURITY_PATCH.takeIf { it.isNotBlank() } ?: "Unreported"

        return listOf(
            CapabilityStatus(
                id = "filesleuth_generic",
                title = "FileSleuth Generic Intake (SAF + Hashes + Magic)",
                module = SourceModule.FILE,
                state = CapabilityState.AVAILABLE,
                detail = "Active in Phase 1 (Restricted Generic mode; 50 MiB default / 100 MiB hard cap)."
            ),
            CapabilityStatus(
                id = "filesleuth_isolated_parsers",
                title = "FileSleuth Isolated Deep APK Parser",
                module = SourceModule.FILE,
                state = CapabilityState.CONDITIONAL,
                detail = "Implemented: isolated-process APK structure, binary AXML manifest, DEX/ABI & apksig verifier (requires physical-device isolated-process validation; never falls back in-process). PDF/EXIF/PE/ELF parsers remain deferred."
            ),
            CapabilityStatus(
                id = "platform_os_patch",
                title = "OS & Security Patch",
                module = SourceModule.DEVICE,
                state = CapabilityState.AVAILABLE,
                detail = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}) · Patch: $patchLevel"
            ),
            screenLockStatus,
            CapabilityStatus(
                id = "posture_adb_dev_options",
                title = "USB Debugging & Developer Options",
                module = SourceModule.DEVICE,
                state = CapabilityState.UNOBSERVABLE,
                detail = "Third-party Settings.Global reads return 0 on modern Android; never inferred disabled (Audit C-01)."
            ),
            CapabilityStatus(
                id = "posture_storage_encryption",
                title = "Storage Encryption State",
                module = SourceModule.DEVICE,
                state = CapabilityState.UNOBSERVABLE,
                detail = "Not reliably observable for ordinary third-party installs without device-policy context (Audit C-02)."
            ),
            CapabilityStatus(
                id = "device_security_audit",
                title = "Device Security App Inventory",
                module = SourceModule.DEVICE,
                state = CapabilityState.AVAILABLE,
                detail = "Reviews launcher-visible apps, permissions, observable special access, and device posture with explicit completeness reporting."
            ),
            CapabilityStatus(
                id = "phishlens_module",
                title = "PhishLens URL/QR Camera & SafeFetcher",
                module = SourceModule.URL,
                state = CapabilityState.AVAILABLE,
                detail = "Active: offline URL, IDN, Punycode, homograph, live CameraX + bundled ML Kit QR scanning, zero-permission Photo Picker QR decoding, and opt-in SSRF-hardened SafeFetcher (live camera hardware requires physical-device validation)."
            ),
            CapabilityStatus(
                id = "netwatch_dns_vpn",
                title = "NetWatch Network Overview & Local DNS VPN",
                module = SourceModule.NETWORK,
                state = CapabilityState.CONDITIONAL,
                detail = "Implemented: connectivity overview, security-only DNS policy engine, opt-in local split-DNS VpnService (10.215.173.2/32), and cross-module correlation. Requires physical Realme 11x 5G validation (PoC-0.3) and Google Play VpnService policy review."
            )
        )
    }
}
