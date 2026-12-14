package com.example.sentinel.core.designsystem

import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.ImageBitmap

/**
 * Provides on-demand installed app icon loading to feature screens without leaking
 * platform PackageManager imports into feature packages (MODULE_BOUNDARIES.md).
 */
val LocalAppIconLoader = staticCompositionLocalOf<(String) -> ImageBitmap?> {
    { null }
}
