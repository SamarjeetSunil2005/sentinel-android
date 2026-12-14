package com.example.sentinel.platform.files

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.example.sentinel.core.common.DomainError
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.domain.platform.QrImageDecoder
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import com.google.mlkit.vision.barcode.BarcodeScannerOptions
import com.google.mlkit.vision.barcode.BarcodeScanning
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.common.InputImage
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

/**
 * Decodes QR codes from a user-selected image URI (Android Photo Picker, zero storage permissions)
 * using bounded bitmap downsampling (<= 2048px) and bundled on-device ML Kit Barcode Scanning
 * configured strictly for `FORMAT_QR_CODE`.
 *
 * Lives in `platform/files/` so all `ContentResolver.openInputStream` access remains inside
 * the audited file-access boundary.
 */
class AndroidQrImageDecoder(
    private val context: Context
) : QrImageDecoder {

    override suspend fun decodeQrFromImageUri(uriString: String): Outcome<String?> {
        val uri = try {
            Uri.parse(uriString)
        } catch (_: Exception) {
            return Outcome.Failure(DomainError.UnreadableSource("Invalid image URI."))
        }

        val bitmap = try {
            decodeBoundedBitmap(uri)
        } catch (_: SecurityException) {
            return Outcome.Failure(
                DomainError.UnreadableSource(
                    detail = "Permission denied reading selected image.",
                    isPermissionDenied = true
                )
            )
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            return Outcome.Failure(
                DomainError.UnreadableSource("Could not open selected image: ${DiagnosticRedactor.sanitizeText(t.message ?: "error")}")
            )
        } ?: return Outcome.Failure(DomainError.UnreadableSource("Selected file is not a readable image."))

        val options = BarcodeScannerOptions.Builder()
            .setBarcodeFormats(Barcode.FORMAT_QR_CODE)
            .build()
        val scanner = BarcodeScanning.getClient(options)

        return try {
            val inputImage = InputImage.fromBitmap(bitmap, 0)
            val decoded = suspendCancellableCoroutine<Result<String?>> { cont ->
                scanner.process(inputImage)
                    .addOnSuccessListener { barcodes ->
                        val payload = barcodes
                            .asSequence()
                            .mapNotNull { it.rawValue?.trim() }
                            .firstOrNull { it.isNotEmpty() }
                        if (cont.isActive) cont.resume(Result.success(payload))
                    }
                    .addOnFailureListener { exc ->
                        if (cont.isActive) cont.resume(Result.failure(exc))
                    }
            }
            decoded.fold(
                onSuccess = { Outcome.Success(it) },
                onFailure = { exc ->
                    Outcome.Failure(
                        DomainError.Unexpected("QR decoding failed: ${DiagnosticRedactor.sanitizeText(exc.message ?: "error")}")
                    )
                }
            )
        } finally {
            runCatching { scanner.close() }
            if (!bitmap.isRecycled) {
                bitmap.recycle()
            }
        }
    }

    private fun decodeBoundedBitmap(uri: Uri): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { stream ->
            BitmapFactory.decodeStream(stream, null, bounds)
        } ?: return null

        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null

        var sampleSize = 1
        while (bounds.outWidth / sampleSize > MAX_IMAGE_DIMENSION_PX ||
            bounds.outHeight / sampleSize > MAX_IMAGE_DIMENSION_PX
        ) {
            sampleSize *= 2
        }

        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        return context.contentResolver.openInputStream(uri)?.use { stream ->
            BitmapFactory.decodeStream(stream, null, decodeOpts)
        }
    }

    companion object {
        private const val MAX_IMAGE_DIMENSION_PX = 2048
    }
}
