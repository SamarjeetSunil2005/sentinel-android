package com.example.sentinel.core.designsystem

import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier

/**
 * Decouples feature/ UI from platform/camera/ CameraX implementation so ArchitectureBoundaryTest
 * stays clean while allowing deterministic test injection in Robolectric UI tests.
 */
typealias QrCameraPreviewRenderer = @Composable (
    torchEnabled: Boolean,
    onQrCodeDetected: (String) -> Unit,
    onTorchAvailableChanged: (Boolean) -> Unit,
    onCameraError: (String) -> Unit,
    modifier: Modifier
) -> Unit

val LocalQrCameraPreview = staticCompositionLocalOf<QrCameraPreviewRenderer?> { null }
