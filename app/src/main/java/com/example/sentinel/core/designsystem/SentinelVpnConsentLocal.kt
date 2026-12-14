package com.example.sentinel.core.designsystem

import androidx.compose.runtime.staticCompositionLocalOf

/**
 * Decouples feature/netwatch/ from platform VPN consent APIs so ArchitectureBoundaryTest
 * keeps platform VPN classes confined strictly to platform/vpn/.
 *
 * The launcher prepares system VPN consent via platform/vpn/ and launches the Android
 * system VPN consent Activity when needed, invoking [onResult] with true if consent is active.
 */
typealias VpnConsentLauncher = (onResult: (Boolean) -> Unit) -> Unit

val LocalVpnConsentLauncher = staticCompositionLocalOf<VpnConsentLauncher?> { null }
