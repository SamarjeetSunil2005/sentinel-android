package com.example.sentinel.platform.camera

import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import androidx.annotation.OptIn
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.sentinel.engine.url.QrScanThrottle
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import java.util.concurrent.Executors

/**
 * Real CameraX + bundled on-device ML Kit live QR scanner preview.
 *
 * Resource & safety invariants:
 * - Restricts ML Kit strictly to `Barcode.FORMAT_QR_CODE`.
 * - Uses `ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST` on a dedicated single-thread executor.
 * - Guarantees `imageProxy.close()` on every frame (success, failure, null image, or exception).
 * - Throttles duplicate consecutive QR frames via [QrScanThrottle].
 * - Releases camera binding, ML Kit scanner, and executor cleanly in `DisposableEffect.onDispose`.
 * - Never executes, navigates, or launches any decoded QR payload automatically.
 */
@OptIn(ExperimentalGetImage::class)
@Composable
fun CameraXQrPreview(
    torchEnabled: Boolean,
    onQrCodeDetected: (String) -> Unit,
    onTorchAvailableChanged: (Boolean) -> Unit,
    onCameraError: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val latestOnDetected by rememberUpdatedState(onQrCodeDetected)
    val latestOnTorchAvailable by rememberUpdatedState(onTorchAvailableChanged)
    val latestOnError by rememberUpdatedState(onCameraError)

    val previewView = remember(context) {
        PreviewView(context).apply {
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
    }
    var boundCamera by remember { mutableStateOf<Camera?>(null) }
    val throttle = remember { QrScanThrottle() }
    val mainHandler = remember { Handler(Looper.getMainLooper()) }

    LaunchedEffect(boundCamera, torchEnabled) {
        val cam = boundCamera ?: return@LaunchedEffect
        if (cam.cameraInfo.hasFlashUnit()) {
            runCatching { cam.cameraControl.enableTorch(torchEnabled) }
        }
    }

    DisposableEffect(lifecycleOwner, previewView) {
        val analysisExecutor = Executors.newSingleThreadExecutor()
        val scannerOptions = BarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .build()
        val scanner = BarcodeScanning.getClient(scannerOptions)
        var cameraProvider: ProcessCameraProvider? = null
        var disposed = false

        val providerFuture = ProcessCameraProvider.getInstance(context)
        providerFuture.addListener(
            {
                if (disposed) return@addListener
                try {
                    val provider = providerFuture.get()
                    cameraProvider = provider

                    val hasBackCamera = runCatching {
                        provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)
                    }.getOrDefault(false)
                    val selector = when {
                        hasBackCamera -> CameraSelector.DEFAULT_BACK_CAMERA
                        runCatching { provider.hasCamera(CameraSelector.DEFAULT_FRONT_CAMERA) }.getOrDefault(false) ->
                            CameraSelector.DEFAULT_FRONT_CAMERA
                        else -> {
                            latestOnError("No usable camera was found on this device. You can still choose a QR image from your photos.")
                            return@addListener
                        }
                    }

                    val preview = Preview.Builder().build().also {
                        it.surfaceProvider = previewView.surfaceProvider
                    }

                    val imageAnalysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()

                    imageAnalysis.setAnalyzer(analysisExecutor) { imageProxy ->
                        val mediaImage = imageProxy.image
                        if (mediaImage == null || disposed) {
                            imageProxy.close()
                            return@setAnalyzer
                        }
                        try {
                            val inputImage = InputImage.fromMediaImage(
                                mediaImage,
                                imageProxy.imageInfo.rotationDegrees
                            )
                            scanner.process(inputImage)
                                .addOnSuccessListener { barcodes ->
                                    if (disposed) return@addOnSuccessListener
                                    val raw = barcodes
                                        .asSequence()
                                        .mapNotNull { it.rawValue?.trim() }
                                        .firstOrNull { it.isNotEmpty() }
                                    if (raw != null && throttle.shouldAccept(raw, SystemClock.elapsedRealtime())) {
                                        mainHandler.post {
                                            if (!disposed) latestOnDetected(raw)
                                        }
                                    }
                                }
                                .addOnCompleteListener {
                                    imageProxy.close()
                                }
                        } catch (_: Throwable) {
                            imageProxy.close()
                        }
                    }

                    provider.unbindAll()
                    val camera = provider.bindToLifecycle(
                        lifecycleOwner,
                        selector,
                        preview,
                        imageAnalysis
                    )
                    boundCamera = camera
                    latestOnTorchAvailable(camera.cameraInfo.hasFlashUnit())
                } catch (t: Throwable) {
                    latestOnError("Camera could not be started (${t::class.simpleName}). You can still choose a QR image from your photos.")
                }
            },
            ContextCompat.getMainExecutor(context)
        )

        onDispose {
            disposed = true
            boundCamera = null
            runCatching { cameraProvider?.unbindAll() }
            runCatching { scanner.close() }
            runCatching { analysisExecutor.shutdown() }
        }
    }

    AndroidView(
        factory = { previewView },
        modifier = modifier
    )
}
