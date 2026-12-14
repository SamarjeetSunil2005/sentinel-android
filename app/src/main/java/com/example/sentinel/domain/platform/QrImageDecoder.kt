package com.example.sentinel.domain.platform

import com.example.sentinel.core.common.Outcome

/**
 * Pure-domain contract for decoding a QR code from a user-selected image URI
 * (obtained via zero-permission Android Photo Picker `PickVisualMedia`).
 */
interface QrImageDecoder {
    /**
     * Returns `Outcome.Success(rawPayload)` if a QR code was decoded,
     * `Outcome.Success(null)` if the image contained no readable QR code,
     * or `Outcome.Failure` if the image could not be opened or decoded.
     */
    suspend fun decodeQrFromImageUri(uriString: String): Outcome<String?>
}
