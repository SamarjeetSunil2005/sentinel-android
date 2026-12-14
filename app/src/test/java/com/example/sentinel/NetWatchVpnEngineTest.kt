package com.example.sentinel

import android.content.Context
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performScrollToNode
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.sentinel.core.common.DefaultDispatcherProvider
import com.example.sentinel.core.designsystem.LocalVpnConsentLauncher
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.data.local.db.SentinelDatabase
import com.example.sentinel.data.net.SafeFetcher
import com.example.sentinel.data.repository.RoomFileAnalysisRepository
import com.example.sentinel.data.repository.RoomNetWatchRepository
import com.example.sentinel.data.repository.RoomUrlScanRepository
import com.example.sentinel.domain.entity.FileAnalysisRecord
import com.example.sentinel.domain.entity.FileSample
import com.example.sentinel.domain.platform.NetWatchVpnController
import com.example.sentinel.domain.platform.NetWatchVpnSessionStatus
import com.example.sentinel.domain.platform.NetWatchVpnState
import com.example.sentinel.domain.usecase.AddSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.EvaluateDnsPolicyUseCase
import com.example.sentinel.domain.usecase.RefreshNetworkOverviewUseCase
import com.example.sentinel.domain.usecase.RemoveSecurityBlockedDomainUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.file.ExtractedIoc
import com.example.sentinel.engine.file.ExtractedIocType
import com.example.sentinel.engine.file.FileType
import com.example.sentinel.engine.model.AlertState
import com.example.sentinel.engine.model.AnalysisStatus
import com.example.sentinel.engine.model.Confidence
import com.example.sentinel.engine.model.EventMode
import com.example.sentinel.engine.model.IsolationMode
import com.example.sentinel.engine.model.SecurityEvent
import com.example.sentinel.engine.model.Severity
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.network.DnsBlocklistSnapshot
import com.example.sentinel.engine.network.DnsForwardOutcome
import com.example.sentinel.engine.network.DnsForwardingEngine
import com.example.sentinel.engine.network.DnsPacketParser
import com.example.sentinel.engine.network.DnsPolicyAction
import com.example.sentinel.engine.network.DnsUpstreamTransport
import com.example.sentinel.engine.network.IpUdpDnsCodec
import com.example.sentinel.engine.network.IpUdpDnsParseResult
import com.example.sentinel.engine.url.UrlScanSource
import com.example.sentinel.feature.netwatch.NetWatchScreen
import com.example.sentinel.feature.netwatch.NetWatchViewModel
import com.example.sentinel.platform.connectivity.AndroidConnectivityInspector
import com.example.sentinel.platform.files.SafSampleQuarantineStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream

/**
 * Stage E & F tests covering IPv4/IPv6 UDP DNS packet parsing & response checksums,
 * TCP DNS unsupported classification, DnsForwardingEngine (policy blocking, LRU TTL cache,
 * transaction ID validation, loop prevention, concurrency cap, SERVFAIL fallback),
 * NetWatch VPN consent/start/stop/conflict UI states, and cross-module indicator correlation
 * with deduplicated live DNS block alerts.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33], qualifiers = "w412dp-h915dp-xxhdpi")
class NetWatchVpnEngineTest {

    @get:Rule
    val composeRule = createComposeRule()

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun ipUdpDnsCodec_parsesIpv4AndIpv6QueriesBuildsValidResponseChecksumsAndClassifiesTcpDns() {
        val queryPayload = DnsPacketParser.buildSimpleQueryPayload("example.org", transactionId = 0x1A2B)!!
        val clientIpv4 = byteArrayOf(10, 215.toByte(), 173.toByte(), 1)
        val dnsIpv4 = byteArrayOf(10, 215.toByte(), 173.toByte(), 2)

        val ipv4Frame = IpUdpDnsCodec.buildIpv4UdpFrame(
            srcIp = clientIpv4,
            dstIp = dnsIpv4,
            srcPort = 54321,
            dstPort = 53,
            payload = queryPayload
        )!!
        val parsedV4 = IpUdpDnsCodec.parseTunPacket(ipv4Frame) as IpUdpDnsParseResult.ValidDnsQuery
        assertEquals(4, parsedV4.packet.ipVersion)
        assertEquals(54321, parsedV4.packet.srcPort)
        assertEquals(53, parsedV4.packet.dstPort)
        assertEquals("example.org", parsedV4.packet.dnsInfo.qname)

        val nxdomain = DnsPacketParser.buildSyntheticNxdomainResponse(queryPayload)!!
        val respFrameV4 = IpUdpDnsCodec.buildResponseFrame(parsedV4.packet, nxdomain)!!
        // Verify RFC 791 IPv4 header checksum validates to 0
        assertEquals(0, IpUdpDnsCodec.computeIpv4HeaderChecksum(respFrameV4, 0, 20))
        // Verify swapped ports (53 -> 54321)
        assertEquals(53, ((respFrameV4[20].toInt() and 0xFF) shl 8) or (respFrameV4[21].toInt() and 0xFF))
        assertEquals(54321, ((respFrameV4[22].toInt() and 0xFF) shl 8) or (respFrameV4[23].toInt() and 0xFF))

        // IPv6 UDP DNS query + response
        val clientIpv6 = ByteArray(16).apply { this[0] = 0xFD.toByte(); this[15] = 1 }
        val dnsIpv6 = ByteArray(16).apply { this[0] = 0xFD.toByte(); this[15] = 2 }
        val ipv6Frame = IpUdpDnsCodec.buildIpv6UdpFrame(
            srcIp = clientIpv6,
            dstIp = dnsIpv6,
            srcPort = 49152,
            dstPort = 53,
            payload = queryPayload
        )!!
        val parsedV6 = IpUdpDnsCodec.parseTunPacket(ipv6Frame) as IpUdpDnsParseResult.ValidDnsQuery
        assertEquals(6, parsedV6.packet.ipVersion)
        val respFrameV6 = IpUdpDnsCodec.buildResponseFrame(parsedV6.packet, nxdomain)!!
        assertEquals(40 + 8 + nxdomain.size, respFrameV6.size)
        val udpCsumV6 = ((respFrameV6[46].toInt() and 0xFF) shl 8) or (respFrameV6[47].toInt() and 0xFF)
        assertTrue("IPv6 UDP checksum must be non-zero per RFC 8200", udpCsumV6 != 0)

        // TCP port 53 must be classified explicitly as UnsupportedTcpDns
        val tcpFrame = ByteArray(40)
        tcpFrame[0] = 0x45
        tcpFrame[3] = 40
        tcpFrame[9] = 6 // TCP
        tcpFrame[20] = 0xC0.toByte()
        tcpFrame[21] = 0x01
        tcpFrame[22] = 0x00
        tcpFrame[23] = 53
        val tcpResult = IpUdpDnsCodec.parseTunPacket(tcpFrame)
        assertTrue(tcpResult is IpUdpDnsParseResult.UnsupportedTcpDns)
    }

    @Test
    fun dnsForwardingEngine_enforcesPolicyCachesTtlValidatesTxIdPreventsLoopsAndCapsConcurrency(): Unit = runBlocking {
        var nowMs = 1_770_300_000_000L
        val clock = object : SentinelClock { override fun nowUtcMs(): Long = nowMs }
        var upstreamCalls = 0
        var respondWithWrongTxId = false

        val transport = object : DnsUpstreamTransport {
            override suspend fun forward(upstreamIp: String, queryBytes: ByteArray, timeoutMs: Long): ByteArray {
                upstreamCalls++
                val txId = if (respondWithWrongTxId) {
                    0x9999
                } else {
                    ((queryBytes[0].toInt() and 0xFF) shl 8) or (queryBytes[1].toInt() and 0xFF)
                }
                return buildDnsAResponse(queryBytes, txId, ttlSeconds = 30)
            }
        }
        val engine = DnsForwardingEngine(transport, clock, maxCacheEntries = 8, maxInFlight = 2)

        // 1. Loop prevention sanitizes virtual TUN/DNS and loopback addresses
        val sanitized = DnsForwardingEngine.sanitizeUpstreams(
            listOf("10.215.173.2", "10.215.173.1", "127.0.0.1", "::1", "fd00:215:173::2", "1.1.1.1", "8.8.8.8")
        )
        assertEquals(listOf("1.1.1.1", "8.8.8.8"), sanitized)

        // 2. Blocked domain returns synthetic NXDOMAIN without touching upstream
        val blockedQuery = DnsPacketParser.buildSimpleQueryPayload("sub.evil-malware.example", transactionId = 0x3344)!!
        val blockedOutcome = engine.processQuery(
            queryPayload = blockedQuery,
            blocklist = DnsBlocklistSnapshot(userBlockedDomains = setOf("evil-malware.example")),
            upstreamServers = listOf("1.1.1.1")
        ) as DnsForwardOutcome.Blocked
        assertTrue(blockedOutcome.isSynthetic)
        assertEquals(0, upstreamCalls)
        val parsedNx = DnsPacketParser.parseDnsPayload(blockedOutcome.responsePayload)!!
        assertEquals(0x3344, parsedNx.transactionId)
        assertEquals(3, parsedNx.rcode) // NXDOMAIN

        // 3. Allowed domain forwards upstream, caches TTL, and patches txId on cache hit
        val q1 = DnsPacketParser.buildSimpleQueryPayload("safe-site.example", transactionId = 0x1111)!!
        val f1 = engine.processQuery(q1, DnsBlocklistSnapshot(), listOf("1.1.1.1"))
        assertTrue(f1 is DnsForwardOutcome.ForwardedAllowed)
        assertEquals(1, upstreamCalls)

        val q2 = DnsPacketParser.buildSimpleQueryPayload("safe-site.example", transactionId = 0x2222)!!
        val f2 = engine.processQuery(q2, DnsBlocklistSnapshot(), listOf("1.1.1.1")) as DnsForwardOutcome.CachedAllowed
        assertEquals(1, upstreamCalls)
        assertEquals(0x2222, DnsPacketParser.parseDnsPayload(f2.responsePayload)!!.transactionId)

        // Advance clock beyond 30s TTL -> must forward upstream again
        nowMs += 31_000L
        val f3 = engine.processQuery(q2, DnsBlocklistSnapshot(), listOf("1.1.1.1"))
        assertTrue(f3 is DnsForwardOutcome.ForwardedAllowed)
        assertEquals(2, upstreamCalls)

        // 4. Mismatched upstream transaction ID rejected -> returns SERVFAIL (RCODE=2)
        respondWithWrongTxId = true
        val qBad = DnsPacketParser.buildSimpleQueryPayload("spoof-check.example", transactionId = 0x7777)!!
        val failed = engine.processQuery(qBad, DnsBlocklistSnapshot(), listOf("1.1.1.1")) as DnsForwardOutcome.UpstreamFailed
        assertNotNull(failed.fallbackResponsePayload)
        assertEquals(2, DnsPacketParser.parseDnsPayload(failed.fallbackResponsePayload!!)!!.rcode)

        // 5. Concurrency cap rejects overflow immediately with SERVFAIL
        val gate = CompletableDeferred<Unit>()
        val blockingEngine = DnsForwardingEngine(
            upstreamTransport = object : DnsUpstreamTransport {
                override suspend fun forward(upstreamIp: String, queryBytes: ByteArray, timeoutMs: Long): ByteArray? {
                    gate.await()
                    return null
                }
            },
            clock = clock,
            maxInFlight = 1
        )
        val inFlightJob = async {
            blockingEngine.processQuery(
                DnsPacketParser.buildSimpleQueryPayload("slow1.example", 0x0101)!!,
                DnsBlocklistSnapshot(),
                listOf("1.1.1.1")
            )
        }
        // Yield briefly so first query acquires the single permit
        kotlinx.coroutines.yield()
        val overflow = blockingEngine.processQuery(
            DnsPacketParser.buildSimpleQueryPayload("slow2.example", 0x0102)!!,
            DnsBlocklistSnapshot(),
            listOf("1.1.1.1")
        ) as DnsForwardOutcome.UpstreamFailed
        assertEquals("CONCURRENCY_LIMIT_REACHED", overflow.reason)
        gate.complete(Unit)
        inFlightJob.await()
    }

    @Test
    fun netWatchScreen_disclosureDialogStartsAndStopsLiveVpnWithHonestStatus() {
        org.robolectric.Shadows.shadowOf(context as android.app.Application)
            .grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val clock = object : SentinelClock { override fun nowUtcMs() = 1_770_300_000_000L }
            val dispatchers = DefaultDispatcherProvider()
            val repo = RoomNetWatchRepository(db)
            val fakeStatus = MutableStateFlow(NetWatchVpnSessionStatus())
            val fakeController = object : NetWatchVpnController {
                override val status: StateFlow<NetWatchVpnSessionStatus> = fakeStatus
                override fun isVpnPermissionGranted(): Boolean = true
                override fun startMonitoring() {
                    fakeStatus.value = NetWatchVpnSessionStatus(
                        state = NetWatchVpnState.RUNNING,
                        sessionId = "sess-1",
                        activeSinceUtcMs = clock.nowUtcMs(),
                        queriesObserved = 14,
                        queriesBlocked = 2,
                        activeUpstreamDns = listOf("1.1.1.1")
                    )
                }
                override fun stopMonitoring() {
                    fakeStatus.value = fakeStatus.value.copy(state = NetWatchVpnState.STOPPED)
                }
                override fun onPermissionResult(granted: Boolean) {
                    if (granted) startMonitoring()
                }
            }
            val vm = NetWatchViewModel(
                refreshNetworkOverview = RefreshNetworkOverviewUseCase(
                    connectivityInspector = AndroidConnectivityInspector(context, clock),
                    repository = repo,
                    dispatchers = dispatchers
                ),
                addSecurityBlockedDomain = AddSecurityBlockedDomainUseCase(repo, clock, dispatchers),
                removeSecurityBlockedDomain = RemoveSecurityBlockedDomainUseCase(repo, dispatchers),
                evaluateDnsPolicy = EvaluateDnsPolicyUseCase(repo, clock, dispatchers),
                repository = repo,
                vpnController = fakeController
            )

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    CompositionLocalProvider(
                        LocalVpnConsentLauncher provides { onResult -> onResult(true) }
                    ) {
                        NetWatchScreen(viewModel = vm)
                    }
                }
            }

            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_vpn_start_button"))
            composeRule.onNodeWithTag("netwatch_vpn_start_button").performClick()
            composeRule.waitForIdle()

            // Explicit Play VpnService & limitations disclosure dialog must appear before start
            composeRule.onNodeWithTag("netwatch_vpn_consent_dialog").assertIsDisplayed()
            composeRule.onNodeWithTag("netwatch_vpn_consent_confirm").performClick()
            composeRule.waitForIdle()

            composeRule.onNodeWithTag("netwatch_screen").performScrollToIndex(0)
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasText("Live DNS active"))
            composeRule.onNodeWithText("Live DNS active").assertIsDisplayed()
            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_vpn_stop_button"))
            composeRule.onNodeWithTag("netwatch_vpn_stop_button").assertIsDisplayed()
            composeRule.onNodeWithTag("netwatch_vpn_stop_button").performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_vpn_start_button"))
            composeRule.onNodeWithTag("netwatch_vpn_start_button").assertIsDisplayed()
        } finally {
            db.close()
        }
    }

    @Test
    fun stageF_crossModuleCorrelationUnifiesApkPhishLensAndDeduplicatedLiveNetWatchDns(): Unit = runBlocking {
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val clock = object : SentinelClock { override fun nowUtcMs() = 1_770_400_000_000L }
            val dispatchers = DefaultDispatcherProvider()
            val netRepo = RoomNetWatchRepository(db)
            val urlRepo = RoomUrlScanRepository(db)
            val fileRepo = RoomFileAnalysisRepository(db, SafSampleQuarantineStore(context))

            // 1. FileSleuth APK deep indicator for c2-shared.example
            val analysisId = "apk-corr-1"
            fileRepo.saveAnalysisBundle(
                record = FileAnalysisRecord(
                    id = analysisId,
                    sample = FileSample(
                        id = "sample-corr-1",
                        sha256 = "9".repeat(64),
                        sha1 = "8".repeat(40),
                        md5 = "7".repeat(32),
                        sizeBytes = 1024L,
                        detectedType = FileType.APK_ARCHIVE,
                        signatureLabel = "APK",
                        magicHexPreview = "50 4B 03 04",
                        detectionConfidence = Confidence.HIGH,
                        declaredMime = "application/vnd.android.package-archive",
                        firstOriginalName = "dropper.apk",
                        origin = "SAF_PICKER",
                        importedAtUtcMs = clock.nowUtcMs(),
                        storedPath = null,
                        storedUntilUtcMs = null,
                        pinned = false
                    ),
                    engineVersion = "1.0.0",
                    rulesetVersion = "apk-v1",
                    isolationMode = IsolationMode.ISOLATED_SERVICE,
                    status = AnalysisStatus.COMPLETE,
                    verdict = Verdict.SUSPICIOUS,
                    findings = emptyList(),
                    checksRun = listOf("APK manifest"),
                    checksNotRun = emptyList(),
                    limitsHit = emptyList(),
                    stageTimingsMs = emptyMap(),
                    startedAtUtcMs = clock.nowUtcMs(),
                    completedAtUtcMs = clock.nowUtcMs() + 5L
                ),
                securityEvent = SecurityEvent(
                    id = "evt-corr-1",
                    type = "FILE_ANALYSIS_COMPLETED",
                    sourceModule = SourceModule.FILE,
                    occurredAtUtcMs = clock.nowUtcMs(),
                    lastOccurredAtUtcMs = clock.nowUtcMs(),
                    recordedAtUtcMs = clock.nowUtcMs(),
                    occurrenceCount = 1,
                    severity = Severity.MEDIUM,
                    confidence = Confidence.HIGH,
                    summary = "APK deep analysis completed",
                    entityKind = "FILE_ANALYSIS",
                    entityRef = analysisId,
                    mode = EventMode.MANUAL,
                    alertState = AlertState.NONE,
                    dedupeKey = null
                )
            )
            fileRepo.recordApkDeepIndicators(
                analysisId = analysisId,
                packageName = "com.example.dropper",
                signerSha256Digests = listOf("a".repeat(64)),
                extractedIocs = listOf(
                    ExtractedIoc(
                        type = ExtractedIocType.DOMAIN,
                        value = "c2-shared.example",
                        normalizedValue = "c2-shared.example",
                        sourceOffset = -1L
                    )
                ),
                observedAtUtcMs = clock.nowUtcMs()
            )

            // 2. PhishLens URL scan for https://c2-shared.example/login
            val analyzeUrl = AnalyzeUrlUseCase(urlRepo, emptyList(), SafeFetcher(), clock, dispatchers)
            analyzeUrl("https://c2-shared.example/login", UrlScanSource.MANUAL_INPUT, allowSafeFetch = false)

            // 3. Two repeated live NetWatch VPN blocked DNS observations in same session
            netRepo.recordMonitorSessionStart("live-sess-1", clock.nowUtcMs())
            netRepo.recordLiveDnsObservation(
                id = "live-obs-1",
                sessionId = "live-sess-1",
                domainNorm = "c2-shared.example",
                qtype = 1,
                action = DnsPolicyAction.BLOCK_USER_LIST,
                matchedRule = "c2-shared.example",
                observedAtUtcMs = clock.nowUtcMs() + 100L
            )
            netRepo.recordLiveDnsObservation(
                id = "live-obs-2",
                sessionId = "live-sess-1",
                domainNorm = "c2-shared.example",
                qtype = 1,
                action = DnsPolicyAction.BLOCK_USER_LIST,
                matchedRule = "c2-shared.example",
                observedAtUtcMs = clock.nowUtcMs() + 200L
            )
            netRepo.recordMonitorSessionEnd("live-sess-1", clock.nowUtcMs() + 300L, "USER_STOPPED")

            // Verify stats incremented cleanly to 2 total / 2 blocked
            val stat = db.netWatchDao().findDomainStat("c2-shared.example")
            assertEquals(2, stat?.totalCount)
            assertEquals(2, stat?.blockedCount)

            // Verify live blocked alert deduplicated to a single event with occurrenceCount = 2
            val events = db.securityEventDao().observeRecentEvents(20).first()
                .filter { it.type == "DNS_POLICY_BLOCK_LIVE" }
            assertEquals(1, events.size)
            assertEquals(2, events.first().occurrenceCount)
            assertTrue(events.first().summary.contains("SYSTEM_RESOLVER"))

            // Verify non-causal cross-module correlation joins FILE_ANALYSIS + URL_SCAN + DNS_OBSERVATION
            val correlations = netRepo.observeCrossModuleCorrelations().first()
            val match = correlations.firstOrNull { it.indicatorValue == "c2-shared.example" }
            assertNotNull("Expected shared correlation for c2-shared.example", match)
            assertEquals(listOf("DNS_OBSERVATION", "FILE_ANALYSIS", "URL_SCAN"), match?.subjectKinds)
            assertFalse(match!!.explanation.contains("caused", ignoreCase = false) && !match.explanation.contains("does not prove"))
        } finally {
            db.close()
        }
    }

    private fun buildDnsAResponse(query: ByteArray, txId: Int, ttlSeconds: Int): ByteArray {
        val parsed = DnsPacketParser.parseDnsPayload(query)!!
        val baos = ByteArrayOutputStream()
        // Header (12 bytes): txId, flags QR=1 RD=1 RA=1 RCODE=0, QDCOUNT=1, ANCOUNT=1, NS=0, AR=0
        baos.write((txId ushr 8) and 0xFF)
        baos.write(txId and 0xFF)
        baos.write(0x81)
        baos.write(0x80)
        baos.write(0x00); baos.write(0x01)
        baos.write(0x00); baos.write(0x01)
        baos.write(0x00); baos.write(0x00)
        baos.write(0x00); baos.write(0x00)
        // Question section copied verbatim
        baos.write(query, 12, parsed.questionEndOffset - 12)
        // Answer RR: pointer to offset 12 (0xC00C), TYPE=A (1), CLASS=IN (1), TTL, RDLENGTH=4, 93.184.216.34
        baos.write(0xC0); baos.write(0x0C)
        baos.write(0x00); baos.write(0x01)
        baos.write(0x00); baos.write(0x01)
        baos.write((ttlSeconds ushr 24) and 0xFF)
        baos.write((ttlSeconds ushr 16) and 0xFF)
        baos.write((ttlSeconds ushr 8) and 0xFF)
        baos.write(ttlSeconds and 0xFF)
        baos.write(0x00); baos.write(0x04)
        baos.write(93); baos.write(184); baos.write(216); baos.write(34)
        return baos.toByteArray()
    }
}
