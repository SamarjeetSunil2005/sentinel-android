package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToNode
import androidx.compose.ui.test.performTextInput
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.common.Outcome
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.local.db.entity.IndicatorEntity
import com.example.sentinel.data.net.DnsLookup
import com.example.sentinel.data.net.SafeFetcher
import com.example.sentinel.data.repository.LocalIndicatorReputationProvider
import com.example.sentinel.data.repository.RoomUrlScanRepository
import com.example.sentinel.domain.platform.LinkSafeFetcher
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.DeleteUrlScanUseCase
import com.example.sentinel.domain.usecase.ObserveUrlScansUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.model.EvidenceClass
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.url.IpAddressPolicy
import com.example.sentinel.engine.url.QrPayloadParser
import com.example.sentinel.engine.url.QrPayloadType
import com.example.sentinel.engine.url.SafeFetchSummary
import com.example.sentinel.engine.url.UrlAnalyzer
import com.example.sentinel.engine.url.UrlScanSource
import com.example.sentinel.feature.phishlens.PhishLensScreen
import com.example.sentinel.feature.phishlens.PhishLensViewModel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.net.InetAddress

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class PhishLensTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun urlAnalyzer_detectsHomographsCredentialsObfuscatedIpsAndRedactsQueries() {
        // 1. Mixed Cyrillic/Latin homograph ('\u0430' = Cyrillic small 'a')
        val homograph = UrlAnalyzer.analyzeOffline("https://p\u0430ypal.com/signin?token=secret123")
        assertTrue(homograph.isIdn)
        assertTrue(homograph.hasHomographRisk)
        assertTrue(homograph.asciiHost.startsWith("xn--"))
        assertTrue(homograph.findings.any { it.code == "PL-URL-003" && it.severity == Severity.HIGH })
        assertEquals(Verdict.SUSPICIOUS, homograph.verdict)
        assertFalse("Query token value must be redacted", homograph.redactedUrl.contains("secret123"))
        assertTrue(homograph.redactedUrl.contains("token=<redacted>"))

        // 2. Embedded userinfo credentials (@ trick)
        val credTrick = UrlAnalyzer.analyzeOffline("https://accounts.google.com@evil-login.example/verify")
        assertTrue(credTrick.hasEmbeddedCredentials)
        assertTrue(credTrick.findings.any { it.code == "PL-URL-002" && it.severity == Severity.HIGH })
        assertEquals(Verdict.SUSPICIOUS, credTrick.verdict)

        // 3. Non-web scheme
        val jsScheme = UrlAnalyzer.analyzeOffline("javascript:alert(1)")
        assertTrue(jsScheme.findings.any { it.code == "PL-URL-001" && it.severity == Severity.HIGH })
        assertEquals(Verdict.SUSPICIOUS, jsScheme.verdict)

        // 4. Obfuscated decimal & hex IPv4 literals targeting loopback
        val decLoopback = UrlAnalyzer.analyzeOffline("http://2130706433/admin")
        assertTrue(decLoopback.isIpLiteral)
        assertEquals("127.0.0.1", decLoopback.extractedIp)
        assertTrue(decLoopback.findings.any { it.code == "PL-URL-004" && it.severity == Severity.HIGH })

        val hexLoopback = UrlAnalyzer.analyzeOffline("http://0x7f000001/")
        assertEquals("127.0.0.1", hexLoopback.extractedIp)

        // 5. Shortener & brand-in-subdomain
        val shortener = UrlAnalyzer.analyzeOffline("https://bit.ly/3xExample")
        assertTrue(shortener.isShortener)
        assertTrue(shortener.findings.any { it.code == "PL-URL-006" })

        val brandSub = UrlAnalyzer.analyzeOffline("https://paypal.security-check.example.xyz/confirm")
        assertTrue(brandSub.findings.any { it.code == "PL-URL-005" })
    }

    @Test
    fun ipAddressPolicy_blocksAllPrivateLoopbackMetadataIpv4MappedAndNat64Ranges() {
        val blockedHosts = listOf(
            "127.0.0.1",
            "10.0.0.5",
            "172.16.12.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "[::1]",
            "[::]",
            "[fc00::1]",
            "[fe80::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:169.254.169.254]",
            "[64:ff9b::10.0.0.1]"
        )
        for (host in blockedHosts) {
            val decision = IpAddressPolicy.parseHostIpLiteral(host)
            assertNotNull("Expected IP literal parse for $host", decision)
            assertFalse("Expected $host to be BLOCKED by SSRF policy", decision!!.allowed)
        }

        val publicIp = IpAddressPolicy.parseHostIpLiteral("93.184.216.34")
        assertNotNull(publicIp)
        assertTrue("Expected public IP 93.184.216.34 to be allowed", publicIp!!.allowed)
    }

    @Test
    fun safeFetcher_blocksPrivateDnsResolutionsMixedRecordsAndNonHttpSchemes() = runTest {
        // 1. Non-HTTP scheme blocked immediately without touching DNS
        var dnsCalled = false
        val fetcherNoDns = SafeFetcher(
            dnsLookup = DnsLookup {
                dnsCalled = true
                emptyList()
            }
        )
        val fileSchemeRes = fetcherNoDns.inspectDestination("file:///etc/hosts")
        assertTrue(fileSchemeRes.blockedByPolicy)
        assertFalse("DNS must never be called for non-HTTP schemes", dnsCalled)

        // 2. Domain resolving to BOTH a public IP and a private/metadata IP must be BLOCKED
        val mixedDnsFetcher = SafeFetcher(
            dnsLookup = DnsLookup {
                listOf(
                    InetAddress.getByAddress(byteArrayOf(93, 184.toByte(), 216.toByte(), 34)),
                    InetAddress.getByAddress(byteArrayOf(169.toByte(), 254.toByte(), 169.toByte(), 254.toByte()))
                )
            }
        )
        val mixedRes = mixedDnsFetcher.inspectDestination("https://rebind-test.example/path")
        assertTrue(mixedRes.attempted)
        assertTrue(mixedRes.blockedByPolicy)
        assertEquals("169.254.169.254", mixedRes.resolvedIp)

        // 3. Domain resolving to IPv4-mapped IPv6 loopback must be BLOCKED
        val v6MappedFetcher = SafeFetcher(
            dnsLookup = DnsLookup {
                listOf(InetAddress.getByName("::ffff:127.0.0.1"))
            }
        )
        val v6Res = v6MappedFetcher.inspectDestination("https://v6-rebind.example/")
        assertTrue(v6Res.blockedByPolicy)
    }

    @Test
    fun qrPayloadParser_classifiesAllPayloadTypesAndMasksWifiPasswords() {
        val wifi = QrPayloadParser.inspect("WIFI:T:WPA;S:CoffeeShop;P:SuperSecret99;H:false;;")
        assertEquals(QrPayloadType.WIFI, wifi.type)
        assertEquals("CoffeeShop", wifi.fields["Network name (SSID)"])
        assertFalse("Wi-Fi password must be masked by default", wifi.fields["Password"]!!.contains("SuperSecret99"))

        val url = QrPayloadParser.inspect("https://example.org/promo")
        assertEquals(QrPayloadType.URL, url.type)
        assertEquals("https://example.org/promo", url.embeddedUrl)

        val email = QrPayloadParser.inspect("mailto:help@example.org?subject=Support")
        assertEquals(QrPayloadType.EMAIL, email.type)
        assertEquals("help@example.org", email.fields["Recipient"])

        val phone = QrPayloadParser.inspect("tel:+15551234567")
        assertEquals(QrPayloadType.PHONE, phone.type)

        val sms = QrPayloadParser.inspect("SMSTO:+15550001111:Hello")
        assertEquals(QrPayloadType.SMS, sms.type)

        val vcard = QrPayloadParser.inspect("BEGIN:VCARD\nFN:Jane Doe\nURL:https://jane.example.org\nEND:VCARD")
        assertEquals(QrPayloadType.VCARD, vcard.type)
        assertEquals("https://jane.example.org", vcard.embeddedUrl)

        val plain = QrPayloadParser.inspect("Just an ordinary coupon code: SAVE20")
        assertEquals(QrPayloadType.PLAIN_TEXT, plain.type)
    }

    @Test
    fun analyzeUrlUseCase_enforcesOptInConsentPersistsToRoomAndMatchesLocalReputation() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val repo = RoomUrlScanRepository(db)
            val repProvider = LocalIndicatorReputationProvider(db)
            var fetchInvokedCount = 0
            val fakeFetcher = object : LinkSafeFetcher {
                override suspend fun inspectDestination(url: String): SafeFetchSummary {
                    fetchInvokedCount++
                    return SafeFetchSummary(
                        attempted = true,
                        completed = false,
                        blockedByPolicy = true,
                        blockReason = "Blocked private range 192.168.1.1",
                        resolvedIp = "192.168.1.1"
                    )
                }
            }
            val useCase = AnalyzeUrlUseCase(
                urlScanRepository = repo,
                reputationProviders = listOf(repProvider),
                safeFetcher = fakeFetcher,
                clock = object : SentinelClock { override fun nowUtcMs() = 1_700_000_000_000L },
                dispatchers = DefaultDispatcherProvider()
            )

            // 1. Offline check MUST NEVER invoke SafeFetcher
            val offlineOutcome = useCase("https://example.org/docs", UrlScanSource.MANUAL_INPUT, allowSafeFetch = false)
            assertTrue(offlineOutcome is Outcome.Success)
            assertEquals(0, fetchInvokedCount)
            assertEquals(Verdict.NOT_FLAGGED, (offlineOutcome as Outcome.Success).value.verdict)

            // 2. Opt-in SafeFetcher policy block -> PL-ACT-002 with POLICY_BLOCK / INFO (NOT KNOWN_MALICIOUS)
            val optInOutcome = useCase("https://internal.example.org/", UrlScanSource.MANUAL_INPUT, allowSafeFetch = true)
            assertTrue(optInOutcome is Outcome.Success)
            assertEquals(1, fetchInvokedCount)
            val optInScan = (optInOutcome as Outcome.Success).value
            assertTrue(optInScan.findings.any {
                it.code == "PL-ACT-002" && it.evidenceClass == EvidenceClass.POLICY_BLOCK && it.severity == Severity.INFO
            })
            assertFalse("Policy block must never be marked KNOWN_MALICIOUS", optInScan.verdict == Verdict.KNOWN_MALICIOUS)

            // 3. Local malicious indicator match -> KNOWN_MALICIOUS
            db.indicatorDao().insertIndicator(
                IndicatorEntity(
                    type = "DOMAIN",
                    valueNorm = "phish-bad.example",
                    firstSeenUtcMs = 1_700_000_000_000L,
                    lastSeenUtcMs = 1_700_000_000_000L,
                    aggReputation = "MALICIOUS",
                    aggConfidence = 95
                )
            )
            val blockedOutcome = useCase("https://login.phish-bad.example/auth", UrlScanSource.SHARE_INTENT, allowSafeFetch = false)
            assertTrue(blockedOutcome is Outcome.Success)
            assertEquals(Verdict.KNOWN_MALICIOUS, (blockedOutcome as Outcome.Success).value.verdict)

            // 4. Verify Room persistence
            val saved = repo.observeRecentScans(limit = 10).first()
            assertEquals(3, saved.size)
        } finally {
            db.close()
        }
    }

    @Test
    fun phishLensScreen_checksOfflineAndRequiresConsentDialogBeforeSafeFetch() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val repo = RoomUrlScanRepository(db)
            val useCase = AnalyzeUrlUseCase(
                urlScanRepository = repo,
                reputationProviders = listOf(LocalIndicatorReputationProvider(db)),
                safeFetcher = object : LinkSafeFetcher {
                    override suspend fun inspectDestination(url: String) =
                        SafeFetchSummary(attempted = true, completed = true, finalHost = "example.org", httpStatusCode = 200)
                },
                clock = object : SentinelClock { override fun nowUtcMs() = System.currentTimeMillis() },
                dispatchers = DefaultDispatcherProvider()
            )
            val vm = PhishLensViewModel(
                analyzeUrl = useCase,
                observeUrlScans = ObserveUrlScansUseCase(repo),
                deleteUrlScan = DeleteUrlScanUseCase(repo, DefaultDispatcherProvider())
            )

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    PhishLensScreen(viewModel = vm)
                }
            }

            composeRule.onNodeWithTag("phishlens_url_input").performTextInput("https://bank.com@evil.example/login")
            composeRule.waitForIdle()
            assertEquals("https://bank.com@evil.example/login", vm.uiState.value.urlInput)
            composeRule.onNodeWithTag("phishlens_check_button").performClick()

            composeRule.waitUntil(timeoutMillis = 5_000) {
                composeRule.onAllNodesWithTag("phishlens_screen").fetchSemanticsNodes()
                vm.uiState.value.activeScan != null || vm.uiState.value.errorMessage != null
            }
            assertEquals(null, vm.uiState.value.errorMessage)
            assertNotNull("Expected activeScan after clicking check (isChecking=${vm.uiState.value.isChecking})", vm.uiState.value.activeScan)

            composeRule.onNodeWithTag("phishlens_screen")
                .performScrollToNode(androidx.compose.ui.test.hasTestTag("phishlens_result_section"))
            composeRule.onNodeWithText("Suspicious link traits detected").assertIsDisplayed()

            // Scroll back to input card and verify live destination button shows explicit consent dialog
            composeRule.onNodeWithTag("phishlens_screen")
                .performScrollToNode(androidx.compose.ui.test.hasTestTag("phishlens_safefetch_button"))
            composeRule.onNodeWithTag("phishlens_safefetch_button").performClick()
            composeRule.onNodeWithText("Inspect live destination?").assertIsDisplayed()
            composeRule.onNodeWithTag("safefetch_cancel_button").performClick()
        } finally {
            db.close()
        }
    }

    @Test
    fun ipAddressPolicy_enforcesIpv6GlobalAllowlistZoneIdsAndDeprecatedRanges() {
        val blockedSpecial = listOf(
            "192.88.99.1",
            "[::127.0.0.1]",
            "[::ffff:0:127.0.0.1]",
            "[64:ff9b:1::1]",
            "[100::1]",
            "[2001:0::1]",
            "[2001:2::1]",
            "[2001:10::1]",
            "[2001:20::1]",
            "[2001:db8::1]",
            "[2002:7f00:1::1]",
            "[3fff::1]",
            "[4000::1]",
            "[fe80::1%eth0]",
            "[2606:4700:4700::1111%wlan0]"
        )
        for (host in blockedSpecial) {
            val decision = IpAddressPolicy.parseHostIpLiteral(host)
            assertNotNull("Expected IP literal parse for $host", decision)
            assertFalse("Expected $host to be BLOCKED by IPv6 allowlist/policy", decision!!.allowed)
        }

        // Valid global unicast IPv6 and NAT64/mapped public IPv4 remain allowed
        val allowedHosts = listOf(
            "[2606:4700:4700::1111]",
            "[2001:4860:4860::8888]",
            "[2606:2800:220:1:248:1893:25c8:1946]",
            "[64:ff9b::93.184.216.34]"
        )
        for (host in allowedHosts) {
            val decision = IpAddressPolicy.parseHostIpLiteral(host)
            assertNotNull("Expected IP literal parse for $host", decision)
            assertTrue("Expected global IPv6 $host to be allowed (reason=${decision!!.blockReason})", decision.allowed)
        }
    }

    @Test
    fun urlAnalyzer_redactsUserInfoValidatesSchemePortLabelAndDoubleEncodedRedirects() {
        // 1. Userinfo secret must NOT leak into PL-URL-002 evidence
        val cred = UrlAnalyzer.analyzeOffline("https://alice:SuperSecretPass99@evil.example/login")
        val credFinding = cred.findings.first { it.code == "PL-URL-002" }
        assertTrue(credFinding.evidence.none { (it.value ?: "").contains("SuperSecretPass99") })

        // 2. Missing // after scheme and invalid port range
        val missingSlashes = UrlAnalyzer.analyzeOffline("https:example.com/path")
        assertTrue(missingSlashes.findings.any { it.code == "PL-URL-001" })

        val badPort = UrlAnalyzer.analyzeOffline("https://example.com:99999/path")
        assertTrue(badPort.findings.any { it.code == "PL-URL-001" })

        // 3. Oversized DNS label (> 63 chars)
        val longLabel = "a".repeat(65)
        val oversized = UrlAnalyzer.analyzeOffline("https://$longLabel.example.com/")
        assertTrue(oversized.findings.any { it.code == "PL-URL-001" })

        // 4. Double-encoded and protocol-relative open redirects
        val doubleEnc = UrlAnalyzer.analyzeOffline("https://trusted.example/go?next=https%253A%252F%252Fphish.example")
        assertTrue(doubleEnc.findings.any { it.code == "PL-URL-011" })

        val protoRel = UrlAnalyzer.analyzeOffline("https://trusted.example/go?redirect=//phish.example/login")
        assertTrue(protoRel.findings.any { it.code == "PL-URL-011" })

        // 5. Fullwidth dot normalization
        val fullwidth = UrlAnalyzer.analyzeOffline("https://example\uFF0Ecom/check")
        assertEquals("example.com", fullwidth.asciiHost)
        assertTrue(fullwidth.isIdn)

        // 6. HTTPS -> HTTP downgrade finding (PL-ACT-003)
        val downgraded = UrlAnalyzer.analyzeOffline(
            rawInput = "https://short.example/go",
            safeFetchSummary = SafeFetchSummary(
                attempted = true,
                completed = true,
                finalHost = "dest.example",
                downgradedToHttp = true
            )
        )
        assertTrue(downgraded.findings.any { it.code == "PL-ACT-003" && it.severity == Severity.MEDIUM })
    }

    @Test
    fun qrPayloadParser_capsOversizedPayloadsAndRedactsWifiPasswordInRawPayload() {
        val wifi = QrPayloadParser.inspect("WIFI:T:WPA;S:GuestNet;P:MyTopSecretWifiPass;H:true;;")
        assertFalse("Wi-Fi password must not appear in rawPayload", wifi.rawPayload.contains("MyTopSecretWifiPass"))
        assertTrue(wifi.rawPayload.contains("P:<redacted>"))

        val huge = "A".repeat(10_000)
        val parsed = QrPayloadParser.inspect(huge)
        assertEquals(QrPayloadParser.MAX_QR_PAYLOAD_LENGTH, parsed.rawPayload.length)
        assertTrue(parsed.fields.containsKey("Payload limit"))
    }

    @Test
    fun safeFetcher_handlesRedirects405FallbackOversizedBodyDowngradeRedactionAndCancellation() = runTest {
        val publicIp = listOf(InetAddress.getByAddress(byteArrayOf(93, 184.toByte(), 216.toByte(), 34)))
        val fixedDns = DnsLookup { publicIp }

        // Helper to build a SafeFetcher backed by an offline mock OkHttp interceptor
        fun fetcherWithHandler(handler: (okhttp3.Request) -> okhttp3.Response): SafeFetcher {
            val client = SafeFetcher.defaultBaseClient().newBuilder()
                .addInterceptor { chain -> handler(chain.request()) }
                .build()
            return SafeFetcher(dnsLookup = fixedDns, baseClient = client)
        }

        // 1. HTTPS -> HTTP redirect + query secret redaction + 405 HEAD -> bounded GET fallback with oversized (>64 KiB) HTML body
        var headCalls = 0
        var getCalls = 0
        val fallbackFetcher = fetcherWithHandler { req ->
            when {
                req.url.host == "start.example" -> okhttp3.Response.Builder()
                    .request(req)
                    .protocol(okhttp3.Protocol.HTTP_1_1)
                    .code(302)
                    .message("Found")
                    .header("Location", "http://dest.example/landing?secret_token=XYZ999")
                    .body(ByteArray(0).toResponseBody(null))
                    .build()

                req.method == "HEAD" -> {
                    headCalls++
                    okhttp3.Response.Builder()
                        .request(req)
                        .protocol(okhttp3.Protocol.HTTP_1_1)
                        .code(405)
                        .message("Method Not Allowed")
                        .body(ByteArray(0).toResponseBody(null))
                        .build()
                }

                else -> {
                    getCalls++
                    val html = "<html><head><title>Safe Page</title></head><body>" + "x".repeat(SafeFetcher.MAX_BODY_BYTES * 2) + "</body></html>"
                    okhttp3.Response.Builder()
                        .request(req)
                        .protocol(okhttp3.Protocol.HTTP_1_1)
                        .code(200)
                        .message("OK")
                        .header("Content-Type", "text/html; charset=utf-8")
                        .body(html.toByteArray().toResponseBody(null))
                        .build()
                }
            }
        }

        val summary = fallbackFetcher.inspectDestination("https://start.example/go?api_key=TOPSECRET")
        assertTrue(summary.completed)
        assertFalse(summary.blockedByPolicy)
        assertTrue("HTTPS -> HTTP downgrade must be flagged", summary.downgradedToHttp)
        assertEquals(1, headCalls)
        assertEquals(1, getCalls)
        assertEquals("Safe Page", summary.pageTitle)
        assertEquals("dest.example", summary.finalHost)
        assertFalse("Query secret must be redacted in finalUrl", summary.finalUrl.orEmpty().contains("XYZ999"))
        assertTrue("Query secret must be redacted in redirect chain", summary.redirectChain.none { it.url.contains("TOPSECRET") || it.url.contains("XYZ999") })

        // 2. Redirect loop detection
        val loopFetcher = fetcherWithHandler { req ->
            okhttp3.Response.Builder()
                .request(req)
                .protocol(okhttp3.Protocol.HTTP_1_1)
                .code(301)
                .message("Moved")
                .header("Location", "https://loop.example/step")
                .body(ByteArray(0).toResponseBody(null))
                .build()
        }
        val loopRes = loopFetcher.inspectDestination("https://loop.example/step")
        assertTrue(loopRes.blockedByPolicy)
        assertTrue(loopRes.blockReason.orEmpty().contains("loop", ignoreCase = true))

        // 3. Max redirects (> 5) cap
        val chainFetcher = fetcherWithHandler { req ->
            val n = req.url.encodedPath.removePrefix("/h").toIntOrNull() ?: 0
            okhttp3.Response.Builder()
                .request(req)
                .protocol(okhttp3.Protocol.HTTP_1_1)
                .code(302)
                .message("Found")
                .header("Location", "https://chain.example/h${n + 1}")
                .body(ByteArray(0).toResponseBody(null))
                .build()
        }
        val chainRes = chainFetcher.inspectDestination("https://chain.example/h0")
        assertTrue(chainRes.blockedByPolicy)
        assertTrue(chainRes.blockReason.orEmpty().contains("maximum", ignoreCase = true))
        assertEquals(SafeFetcher.MAX_REDIRECTS + 1, chainRes.redirectChain.size)

        // 4. Redirect to non-HTTP scheme blocked immediately
        val badSchemeFetcher = fetcherWithHandler { req ->
            okhttp3.Response.Builder()
                .request(req)
                .protocol(okhttp3.Protocol.HTTP_1_1)
                .code(302)
                .message("Found")
                .header("Location", "javascript:alert(1)")
                .body(ByteArray(0).toResponseBody(null))
                .build()
        }
        val badSchemeRes = badSchemeFetcher.inspectDestination("https://redirect.example/x")
        assertTrue(badSchemeRes.blockedByPolicy)

        // 5. Redirect targeting private IP blocked on hop 2
        val ssrfRedirectFetcher = SafeFetcher(
            dnsLookup = DnsLookup { host ->
                if (host == "public.example") publicIp
                else listOf(InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
            },
            baseClient = SafeFetcher.defaultBaseClient().newBuilder()
                .addInterceptor { chain ->
                    okhttp3.Response.Builder()
                        .request(chain.request())
                        .protocol(okhttp3.Protocol.HTTP_1_1)
                        .code(302)
                        .message("Found")
                        .header("Location", "http://internal-target.example/admin")
                        .body(ByteArray(0).toResponseBody(null))
                        .build()
                }
                .build()
        )
        val ssrfRes = ssrfRedirectFetcher.inspectDestination("https://public.example/jump")
        assertTrue(ssrfRes.blockedByPolicy)
        assertEquals("127.0.0.1", ssrfRes.resolvedIp)
    }
}
