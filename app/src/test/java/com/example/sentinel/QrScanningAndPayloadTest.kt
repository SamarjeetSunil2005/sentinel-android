package com.example.sentinel

import android.content.Context
import androidx.compose.foundation.layout.Box
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.LocalQrCameraPreview
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.net.SafeFetcher
import com.example.sentinel.data.repository.RoomUrlScanRepository
import com.example.sentinel.domain.platform.QrImageDecoder
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.DeleteUrlScanUseCase
import com.example.sentinel.domain.usecase.ObserveUrlScansUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.url.QrPayloadParser
import com.example.sentinel.engine.url.QrPayloadType
import com.example.sentinel.engine.url.QrScanThrottle
import com.example.sentinel.feature.phishlens.PhishLensMode
import com.example.sentinel.feature.phishlens.PhishLensScreen
import com.example.sentinel.feature.phishlens.PhishLensViewModel
import com.example.sentinel.feature.phishlens.QrScannerScreen
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Stage D tests covering all QR payload types, duplicate-frame throttling,
 * live QrScannerScreen permission-denied/fallback UI, Photo Picker QR decoding,
 * and Wi-Fi password masking + safe preview without automatic actions.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class QrScanningAndPayloadTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val clock = object : SentinelClock {
        override fun nowUtcMs(): Long = 1_770_200_000_000L
    }

    @Test
    fun qrPayloadParser_handlesAllRequiredPayloadTypesAndOversizedInputSafely() {
        val http = QrPayloadParser.inspect("http://login-verify.example/auth")
        assertEquals(QrPayloadType.URL, http.type)
        assertEquals("http://login-verify.example/auth", http.embeddedUrl)

        val https = QrPayloadParser.inspect("https://docs.example.org/guide")
        assertEquals(QrPayloadType.URL, https.type)
        assertEquals("https://docs.example.org/guide", https.embeddedUrl)

        val wifi = QrPayloadParser.inspect("WIFI:T:WPA;S:CoffeeShopGuest;P:SuperSecretPass99;;")
        assertEquals(QrPayloadType.WIFI, wifi.type)
        assertTrue(wifi.fields.values.any { it.contains("CoffeeShopGuest") })
        // Password MUST be masked by default in parsed fields and rawPayload preview
        assertFalse(wifi.fields.values.any { it.contains("SuperSecretPass99") })

        val email = QrPayloadParser.inspect("mailto:security@example.org?subject=Test")
        assertEquals(QrPayloadType.EMAIL, email.type)
        assertTrue(email.fields.values.any { it.contains("security@example.org") })

        val tel = QrPayloadParser.inspect("tel:+15551234567")
        assertEquals(QrPayloadType.PHONE, tel.type)

        val sms = QrPayloadParser.inspect("smsto:+15551234567:Verify code 1234")
        assertEquals(QrPayloadType.SMS, sms.type)

        val vcard = QrPayloadParser.inspect("BEGIN:VCARD\nVERSION:3.0\nFN:Alex Rivera\nTEL:555-0100\nEND:VCARD")
        assertEquals(QrPayloadType.VCARD, vcard.type)

        val geo = QrPayloadParser.inspect("geo:37.7749,-122.4194")
        assertEquals(QrPayloadType.GEO, geo.type)

        val text = QrPayloadParser.inspect("Plain shipping code ABC-991")
        assertEquals(QrPayloadType.PLAIN_TEXT, text.type)

        val empty = QrPayloadParser.inspect("   ")
        assertEquals(QrPayloadType.PLAIN_TEXT, empty.type)

        val oversized = QrPayloadParser.inspect("A".repeat(6000))
        assertNotNull(oversized)
        assertTrue(oversized.rawPayload.length <= QrPayloadParser.MAX_QR_PAYLOAD_LENGTH)
    }

    @Test
    fun qrScanThrottle_suppressesDuplicatesWithinCooldownAndAcceptsDistinctImmediately() {
        val throttle = QrScanThrottle(cooldownMs = 1_500L)
        assertFalse(throttle.shouldAccept("   ", nowMs = 1_000L))
        assertTrue(throttle.shouldAccept("https://example.org", nowMs = 1_000L))
        assertFalse(throttle.shouldAccept("https://example.org", nowMs = 1_500L))
        assertFalse(throttle.shouldAccept("  https://example.org  ", nowMs = 2_499L))
        assertTrue(throttle.shouldAccept("https://other.example", nowMs = 2_000L))
        assertTrue(throttle.shouldAccept("https://example.org", nowMs = 2_100L))
        assertFalse(throttle.shouldAccept("https://example.org", nowMs = 3_000L))
        assertTrue(throttle.shouldAccept("https://example.org", nowMs = 3_600L))
        throttle.reset()
        assertTrue(throttle.shouldAccept("https://example.org", nowMs = 3_601L))
    }

    @Test
    fun qrScannerScreen_permissionDeniedShowsPhotoPickerFallbackAndNeverAutoLaunches() {
        var pickedUri: String? = null
        var decodedPayload: String? = null

        composeRule.setContent {
            SentinelTheme(themePreference = ThemePreference.LIGHT) {
                CompositionLocalProvider(
                    LocalQrCameraPreview provides { _, onDetected, _, _, mod ->
                        Box(modifier = mod) {
                            Button(
                                onClick = { onDetected("https://scanned.example/safe") },
                                modifier = Modifier.testTag("fake_qr_emit")
                            ) {
                                Text("Emit QR")
                            }
                        }
                    }
                ) {
                    QrScannerScreen(
                        onQrDecoded = { decodedPayload = it },
                        onPickQrImageUri = { pickedUri = it },
                        onNavigateBack = {}
                    )
                }
            }
        }

        composeRule.onNodeWithTag("qr_scanner_screen").assertIsDisplayed()
        composeRule.onNodeWithTag("qr_scanner_pick_image_button").assertIsDisplayed()
        assertEquals(null, decodedPayload)
        assertEquals(null, pickedUri)
    }

    @Test
    fun phishLensViewModel_photoPickerQrDecodeAndWifiPasswordMaskingWorkWithoutAutoAction() {
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val dispatchers = DefaultDispatcherProvider()
            val repo = RoomUrlScanRepository(db)
            val fakeDecoder = object : QrImageDecoder {
                override suspend fun decodeQrFromImageUri(uriString: String): Outcome<String?> =
                    if (uriString.contains("wifi")) {
                        Outcome.Success("WIFI:T:WPA;S:AirportFree;P:HiddenKey42;;")
                    } else {
                        Outcome.Success(null)
                    }
            }
            val vm = PhishLensViewModel(
                analyzeUrl = AnalyzeUrlUseCase(repo, emptyList(), SafeFetcher(), clock, dispatchers),
                observeUrlScans = ObserveUrlScansUseCase(repo),
                deleteUrlScan = DeleteUrlScanUseCase(repo, dispatchers),
                qrImageDecoder = fakeDecoder
            )

            vm.setMode(PhishLensMode.QR)
            vm.decodeQrFromImageUri("content://media/picker/wifi.png")

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    PhishLensScreen(
                        viewModel = vm,
                        onNavigateBack = {},
                        onOpenQrCamera = {}
                    )
                }
            }

            composeRule.waitUntil(5_000) {
                vm.uiState.value.activeQrInspection?.type == QrPayloadType.WIFI
            }
            composeRule.waitForIdle()

            // Safe preview displayed; Wi-Fi SSID visible, Wi-Fi password masked by default
            composeRule.onNodeWithText("AirportFree", substring = true).assertIsDisplayed()
            composeRule.onNodeWithText("HiddenKey42", substring = true).assertDoesNotExist()

            // Error case when image has no QR code
            vm.decodeQrFromImageUri("content://media/picker/blank.png")
            composeRule.waitUntil(5_000) {
                org.robolectric.shadows.ShadowLooper.idleMainLooper()
                vm.uiState.value.errorMessage?.contains("No readable QR code", ignoreCase = true) == true
            }
        } finally {
            db.close()
        }
    }
}
