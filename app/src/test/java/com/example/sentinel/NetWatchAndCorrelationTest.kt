package com.example.sentinel

import android.content.Context
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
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
import com.example.sentinel.data.local.db.entity.IndicatorOccurrenceEntity
import com.example.sentinel.data.repository.LocalIndicatorReputationProvider
import com.example.sentinel.data.repository.RoomNetWatchRepository
import com.example.sentinel.data.repository.RoomUrlScanRepository
import com.example.sentinel.domain.platform.LinkSafeFetcher
import com.example.sentinel.domain.usecase.AddSecurityBlockedDomainUseCase
import com.example.sentinel.domain.usecase.AnalyzeUrlUseCase
import com.example.sentinel.domain.usecase.EvaluateDnsPolicyUseCase
import com.example.sentinel.domain.usecase.RefreshNetworkOverviewUseCase
import com.example.sentinel.domain.usecase.RemoveSecurityBlockedDomainUseCase
import com.example.sentinel.engine.common.SentinelClock
import com.example.sentinel.engine.model.CorrelationRelation
import com.example.sentinel.engine.model.ThemePreference
import com.example.sentinel.engine.model.Verdict
import com.example.sentinel.engine.network.DnsPacketParser
import com.example.sentinel.engine.network.DnsPolicyAction
import com.example.sentinel.engine.network.DnsPolicyEngine
import com.example.sentinel.engine.url.SafeFetchSummary
import com.example.sentinel.engine.url.UrlScanSource
import com.example.sentinel.feature.netwatch.NetWatchScreen
import com.example.sentinel.feature.netwatch.NetWatchViewModel
import com.example.sentinel.platform.connectivity.AndroidConnectivityInspector
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class NetWatchAndCorrelationTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun dnsPacketParser_parsesIpv4AndIpv6UdpQueriesBuildsNxdomainAndRejectsCompressionLoops() {
        val dnsPayload = DnsPacketParser.buildSimpleQueryPayload("login.example.org", transactionId = 0x1A2B)
        assertNotNull(dnsPayload)

        // 1. Wrap in valid IPv4 (20-byte header) + UDP (8-byte header, dst port 53)
        val ipv4Packet = ByteArray(20 + 8 + dnsPayload!!.size)
        ipv4Packet[0] = 0x45 // IPv4, IHL=5 (20 bytes)
        ipv4Packet[9] = 17   // UDP
        // UDP srcPort = 54321, dstPort = 53
        ipv4Packet[20] = 0xD4.toByte()
        ipv4Packet[21] = 0x31
        ipv4Packet[22] = 0x00
        ipv4Packet[23] = 53
        val udpLen = 8 + dnsPayload.size
        ipv4Packet[24] = ((udpLen ushr 8) and 0xFF).toByte()
        ipv4Packet[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsPayload, 0, ipv4Packet, 28, dnsPayload.size)

        val parsedV4 = DnsPacketParser.parseIpUdpDnsPacket(ipv4Packet)
        assertNotNull(parsedV4)
        assertEquals(4, parsedV4!!.ipVersion)
        assertEquals(0x1A2B, parsedV4.transactionId)
        assertFalse(parsedV4.isResponse)
        assertEquals("login.example.org", parsedV4.qname)
        assertEquals(1, parsedV4.qtype)

        // 2. Wrap in valid IPv6 (40-byte header) + UDP (8-byte header, dst port 53)
        val ipv6Packet = ByteArray(40 + 8 + dnsPayload.size)
        ipv6Packet[0] = 0x60 // IPv6
        ipv6Packet[6] = 17   // Next header = UDP
        ipv6Packet[40] = 0xC0.toByte()
        ipv6Packet[41] = 0x01
        ipv6Packet[42] = 0x00
        ipv6Packet[43] = 53
        ipv6Packet[44] = ((udpLen ushr 8) and 0xFF).toByte()
        ipv6Packet[45] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsPayload, 0, ipv6Packet, 48, dnsPayload.size)

        val parsedV6 = DnsPacketParser.parseIpUdpDnsPacket(ipv6Packet)
        assertNotNull(parsedV6)
        assertEquals(6, parsedV6!!.ipVersion)
        assertEquals("login.example.org", parsedV6.qname)

        // 3. Synthetic NXDOMAIN response echoes transaction ID and sets QR=1, RCODE=3
        val nxdomain = DnsPacketParser.buildSyntheticNxdomainResponse(dnsPayload)
        assertNotNull(nxdomain)
        val parsedResp = DnsPacketParser.parseDnsPayload(nxdomain!!)
        assertNotNull(parsedResp)
        assertEquals(0x1A2B, parsedResp!!.transactionId)
        assertTrue(parsedResp.isResponse)
        assertEquals(3, parsedResp.rcode) // NXDOMAIN
        assertEquals("login.example.org", parsedResp.qname)

        // 4. Malicious compression pointer self-loop (0xC0 0x0C pointing back to offset 12) MUST return null safely
        val loopPayload = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0.toByte(), 0x0C, // self-referencing compression pointer
            0x00, 0x01, 0x00, 0x01
        )
        assertNull("Compression loop must return null without hanging", DnsPacketParser.parseDnsPayload(loopPayload))
    }

    @Test
    fun dnsPolicyEngine_blocksSecurityDomainsAndSubdomainsWithoutAdLists() {
        val userList = setOf("phish-portal.example")

        // Exact & subdomain match blocked with synthetic NXDOMAIN
        val subDecision = DnsPolicyEngine.evaluateDomain("account.phish-portal.example", userList)
        assertNotNull(subDecision)
        assertEquals(DnsPolicyAction.BLOCK_USER_LIST, subDecision!!.action)
        assertEquals("phish-portal.example", subDecision.matchedRule)
        assertNotNull(subDecision.syntheticNxdomainBytes)

        // Clean domain allowed
        val cleanDecision = DnsPolicyEngine.evaluateDomain("example.org", userList)
        assertNotNull(cleanDecision)
        assertEquals(DnsPolicyAction.ALLOW, cleanDecision!!.action)
        assertNull(cleanDecision.syntheticNxdomainBytes)

        // Security-only policy: empty security lists must NOT block arbitrary ad/analytics domains
        val adDomain = DnsPolicyEngine.evaluateDomain("ads.example.com", emptySet(), emptySet())
        assertEquals(DnsPolicyAction.ALLOW, adDomain!!.action)
    }

    @Test
    fun androidConnectivityInspector_returnsStructuredSnapshotInRobolectric() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val inspector = AndroidConnectivityInspector(
            context = context,
            clock = object : SentinelClock { override fun nowUtcMs() = 1_700_000_000_000L }
        )
        val snapshot = inspector.inspectCurrentNetwork()
        assertEquals(1_700_000_000_000L, snapshot.observedAtUtcMs)
        assertNotNull(snapshot.primaryTransport)
        assertNotNull(snapshot.privateDnsMode)
    }

    @Test
    fun crossModuleCorrelation_linksSharedDomainAcrossFileLinkAndNetworkWithoutClaimingCausation() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val clock = object : SentinelClock { override fun nowUtcMs() = 1_700_000_500_000L }
            val dispatchers = DefaultDispatcherProvider()
            val netWatchRepo = RoomNetWatchRepository(db)
            val urlRepo = RoomUrlScanRepository(db)

            // 1. Add domain to NetWatch security blocklist
            val addDomain = AddSecurityBlockedDomainUseCase(netWatchRepo, clock, dispatchers)
            assertTrue(addDomain("shared-threat.example") is Outcome.Success)

            // 2. Simulate FileSleuth recording the same domain as an extracted IOC
            val existingInd = db.indicatorDao().findByTypeAndValue("DOMAIN", "shared-threat.example")
            assertNotNull(existingInd)
            db.indicatorDao().insertOccurrence(
                IndicatorOccurrenceEntity(
                    indicatorId = existingInd!!.id,
                    subjectKind = "FILE_ANALYSIS",
                    subjectId = "file-analysis-1",
                    context = "FILE_EXTRACTED_IOC",
                    byteOffset = null,
                    observedAtUtcMs = clock.nowUtcMs()
                )
            )

            // 3. Scan a URL with PhishLens targeting the same domain -> must match NetWatch blocklist AND record URL_SCAN occurrence
            val analyzeUrl = AnalyzeUrlUseCase(
                urlScanRepository = urlRepo,
                reputationProviders = listOf(LocalIndicatorReputationProvider(db)),
                safeFetcher = object : LinkSafeFetcher {
                    override suspend fun inspectDestination(url: String) = SafeFetchSummary(attempted = false)
                },
                clock = clock,
                dispatchers = dispatchers
            )
            val urlOutcome = analyzeUrl("https://shared-threat.example/verify", UrlScanSource.MANUAL_INPUT, allowSafeFetch = false)
            assertTrue(urlOutcome is Outcome.Success)
            assertEquals(
                "Domain added in NetWatch security blocklist must flag KNOWN_MALICIOUS in PhishLens",
                Verdict.KNOWN_MALICIOUS,
                (urlOutcome as Outcome.Success).value.verdict
            )

            // 4. Evaluate same domain in NetWatch DNS policy -> records DNS_OBSERVATION occurrence
            val evalPolicy = EvaluateDnsPolicyUseCase(netWatchRepo, clock, dispatchers)
            val policyOutcome = evalPolicy("shared-threat.example")
            assertTrue(policyOutcome is Outcome.Success)
            assertEquals(DnsPolicyAction.BLOCK_USER_LIST, (policyOutcome as Outcome.Success).value.action)

            // 5. Verify non-causal cross-module correlation across all 3 modules
            val correlations = netWatchRepo.observeCrossModuleCorrelations().first()
            assertEquals(1, correlations.size)
            val corr = correlations.first()
            assertEquals("shared-threat.example", corr.indicatorValue)
            assertEquals(CorrelationRelation.SHARES_INDICATOR, corr.relation)
            assertTrue(corr.subjectKinds.containsAll(listOf("FILE_ANALYSIS", "URL_SCAN", "DNS_OBSERVATION")))
            assertTrue(
                "Correlation explanation must remain strictly non-causal",
                corr.explanation.contains("does not prove", ignoreCase = true)
            )
        } finally {
            db.close()
        }
    }

    @Test
    fun netWatchScreen_displaysHonestVpnGateAndEvaluatesUserSecurityBlocklist() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val clock = object : SentinelClock { override fun nowUtcMs() = System.currentTimeMillis() }
            val dispatchers = DefaultDispatcherProvider()
            val repo = RoomNetWatchRepository(db)
            val vm = NetWatchViewModel(
                refreshNetworkOverview = RefreshNetworkOverviewUseCase(
                    connectivityInspector = AndroidConnectivityInspector(context, clock),
                    repository = repo,
                    dispatchers = dispatchers
                ),
                addSecurityBlockedDomain = AddSecurityBlockedDomainUseCase(repo, clock, dispatchers),
                removeSecurityBlockedDomain = RemoveSecurityBlockedDomainUseCase(repo, dispatchers),
                evaluateDnsPolicy = EvaluateDnsPolicyUseCase(repo, clock, dispatchers),
                repository = repo
            )

            composeRule.setContent {
                SentinelTheme(themePreference = ThemePreference.LIGHT) {
                    NetWatchScreen(viewModel = vm)
                }
            }

            // Honest PoC-0.3 gate visible
            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_vpn_gate_card"))
            composeRule.onNodeWithText("Device testing required").assertIsDisplayed()

            // Add domain to security blocklist and test subdomain policy
            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_blocklist_input"))
            composeRule.onNodeWithTag("netwatch_blocklist_input").performTextInput("evil-dns.example")
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("netwatch_blocklist_add_button").performClick()

            composeRule.waitUntil(timeoutMillis = 5_000) {
                composeRule.onAllNodesWithTag("netwatch_screen").fetchSemanticsNodes()
                vm.uiState.value.blockedDomains.any { it.domain == "evil-dns.example" }
            }

            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_policy_test_input"))
            composeRule.onNodeWithTag("netwatch_policy_test_input").performTextInput("sub.evil-dns.example")
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("netwatch_policy_test_button").performClick()

            composeRule.waitUntil(timeoutMillis = 5_000) {
                composeRule.onAllNodesWithTag("netwatch_screen").fetchSemanticsNodes()
                vm.uiState.value.lastPolicyDecision != null
            }

            composeRule.onNodeWithTag("netwatch_screen")
                .performScrollToNode(hasTestTag("netwatch_policy_result"))
            composeRule.onNodeWithText("Blocked (your security list)").assertIsDisplayed()
        } finally {
            db.close()
        }
    }

    @Test
    fun dnsPacketParser_rejectsFragmentedIpv4InvalidLengthsMultiQuestionNonStandardOpcodeAndNormalizesIdn() {
        val dnsPayload = DnsPacketParser.buildSimpleQueryPayload("example.org", transactionId = 0x55AA)!!
        val udpLen = 8 + dnsPayload.size

        fun buildIpv4(totalLen: Int, flagsAndFrag: Int): ByteArray {
            val pkt = ByteArray(20 + 8 + dnsPayload.size)
            pkt[0] = 0x45
            pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
            pkt[3] = (totalLen and 0xFF).toByte()
            pkt[6] = ((flagsAndFrag ushr 8) and 0xFF).toByte()
            pkt[7] = (flagsAndFrag and 0xFF).toByte()
            pkt[9] = 17
            pkt[22] = 0x00
            pkt[23] = 53
            pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
            pkt[25] = (udpLen and 0xFF).toByte()
            System.arraycopy(dnsPayload, 0, pkt, 28, dnsPayload.size)
            return pkt
        }

        // 1. Valid IPv4 with explicit totalLength succeeds
        val valid = buildIpv4(totalLen = 20 + udpLen, flagsAndFrag = 0x4000) // DF bit allowed
        assertNotNull(DnsPacketParser.parseIpUdpDnsPacket(valid))

        // 2. Fragmented IPv4 (MF=1 or non-zero fragment offset) MUST be rejected
        val mfResult = DnsPacketParser.parseIpUdpDnsPacketDetailed(buildIpv4(20 + udpLen, 0x2000))
        assertEquals(com.example.sentinel.engine.network.DnsParseResult.Failure(com.example.sentinel.engine.network.DnsParseError.IPV4_FRAGMENTED), mfResult)

        val offsetResult = DnsPacketParser.parseIpUdpDnsPacketDetailed(buildIpv4(20 + udpLen, 0x0008))
        assertEquals(com.example.sentinel.engine.network.DnsParseResult.Failure(com.example.sentinel.engine.network.DnsParseError.IPV4_FRAGMENTED), offsetResult)

        // 3. Invalid IPv4 totalLength (> packet.size or < ihl+8) rejected
        val badTotal = DnsPacketParser.parseIpUdpDnsPacketDetailed(buildIpv4(totalLen = 999, flagsAndFrag = 0))
        assertEquals(com.example.sentinel.engine.network.DnsParseResult.Failure(com.example.sentinel.engine.network.DnsParseError.INVALID_IPV4_TOTAL_LENGTH), badTotal)

        // 4. IPv6 jumbogram (payloadLength=0, nextHeader=0 Hop-by-Hop) and truncated payloadLength rejected
        val ipv6Jumbo = ByteArray(40 + udpLen).apply {
            this[0] = 0x60
            this[4] = 0x00
            this[5] = 0x00
            this[6] = 0x00 // Hop-by-Hop
        }
        assertEquals(
            com.example.sentinel.engine.network.DnsParseResult.Failure(com.example.sentinel.engine.network.DnsParseError.INVALID_IPV6_PAYLOAD_LENGTH),
            DnsPacketParser.parseIpUdpDnsPacketDetailed(ipv6Jumbo)
        )

        val ipv6Trunc = ByteArray(40 + udpLen).apply {
            this[0] = 0x60
            this[4] = 0x01
            this[5] = 0xFF.toByte() // exceeds buffer
            this[6] = 17
        }
        assertEquals(
            com.example.sentinel.engine.network.DnsParseResult.Failure(com.example.sentinel.engine.network.DnsParseError.INVALID_IPV6_PAYLOAD_LENGTH),
            DnsPacketParser.parseIpUdpDnsPacketDetailed(ipv6Trunc)
        )

        // 5. Multi-question (qdCount = 2) rejected
        val multiQ = dnsPayload.copyOf().apply { this[5] = 2 }
        assertEquals(
            com.example.sentinel.engine.network.DnsParseResult.Failure(com.example.sentinel.engine.network.DnsParseError.UNSUPPORTED_QDCOUNT),
            DnsPacketParser.parseDnsPayloadDetailed(multiQ)
        )

        // 6. Overflow-safe bounds check (Int.MAX_VALUE length)
        assertEquals(
            com.example.sentinel.engine.network.DnsParseResult.Failure(com.example.sentinel.engine.network.DnsParseError.INVALID_DNS_BOUNDS),
            DnsPacketParser.parseDnsPayloadDetailed(dnsPayload, offset = 4, length = Int.MAX_VALUE)
        )

        // 7. Non-standard opcode (opcode=5 UPDATE) rejected by buildSyntheticNxdomainResponse
        val updateQuery = dnsPayload.copyOf().apply { this[2] = 0x28 } // opcode = 5
        assertNull("Non-standard opcode must not produce synthetic NXDOMAIN", DnsPacketParser.buildSyntheticNxdomainResponse(updateQuery))

        // 8. IDN Punycode normalization
        assertEquals("xn--mnchen-3ya.de", DnsPacketParser.normalizeDomain("m\u00FCnchen.de"))
        assertEquals("example.org", DnsPacketParser.normalizeDomain("example\uFF0Eorg"))
    }

    @Test
    fun netWatchAndPhishLens_respectIndicatorExpiryDisabledListsAndRecomputeOnUnblock() = runTest {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val db = Room.inMemoryDatabaseBuilder(context, SentinelDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val now = System.currentTimeMillis()
            val netWatchRepo = RoomNetWatchRepository(db)
            val repProvider = LocalIndicatorReputationProvider(db)

            // Seed two lists: one enabled, one disabled
            db.netWatchDao().ensureIndicatorList(
                com.example.sentinel.data.local.db.entity.IndicatorListEntity(
                    id = "enabled_sec_list",
                    name = "Enabled List",
                    kind = "CURATED",
                    classification = "SECURITY_MALICIOUS",
                    defaultAction = "BLOCK",
                    reliability = 90,
                    enabled = true,
                    feedUrl = null,
                    etag = null,
                    lastFetchUtcMs = null,
                    lastSuccessUtcMs = null,
                    entryCount = 2,
                    licenseStatus = "OK",
                    attribution = "Test",
                    apiVersion = "1"
                )
            )
            db.netWatchDao().ensureIndicatorList(
                com.example.sentinel.data.local.db.entity.IndicatorListEntity(
                    id = "disabled_sec_list",
                    name = "Disabled List",
                    kind = "CURATED",
                    classification = "SECURITY_MALICIOUS",
                    defaultAction = "BLOCK",
                    reliability = 90,
                    enabled = false,
                    feedUrl = null,
                    etag = null,
                    lastFetchUtcMs = null,
                    lastSuccessUtcMs = null,
                    entryCount = 1,
                    licenseStatus = "OK",
                    attribution = "Test",
                    apiVersion = "1"
                )
            )

            // 1. Expired indicator on enabled list -> must NOT be active in NetWatch or PhishLens
            val expiredId = db.indicatorDao().insertIndicator(
                IndicatorEntity(
                    type = "DOMAIN",
                    valueNorm = "expired-threat.example",
                    firstSeenUtcMs = now - 100_000,
                    lastSeenUtcMs = now - 50_000,
                    aggReputation = "MALICIOUS",
                    aggConfidence = 95
                )
            )
            db.netWatchDao().upsertIndicatorSource(
                com.example.sentinel.data.local.db.entity.IndicatorSourceEntity(
                    indicatorId = expiredId,
                    listId = "enabled_sec_list",
                    firstSeenUtcMs = now - 100_000,
                    lastSeenUtcMs = now - 50_000,
                    confidence = 95,
                    expiresAtUtcMs = now - 1_000, // already expired
                    tagsJson = "[]",
                    reference = null
                )
            )

            // 2. Disabled-list indicator -> must NOT be active in NetWatch or PhishLens
            val disabledId = db.indicatorDao().insertIndicator(
                IndicatorEntity(
                    type = "DOMAIN",
                    valueNorm = "disabled-list.example",
                    firstSeenUtcMs = now - 10_000,
                    lastSeenUtcMs = now - 10_000,
                    aggReputation = "MALICIOUS",
                    aggConfidence = 90
                )
            )
            db.netWatchDao().upsertIndicatorSource(
                com.example.sentinel.data.local.db.entity.IndicatorSourceEntity(
                    indicatorId = disabledId,
                    listId = "disabled_sec_list",
                    firstSeenUtcMs = now - 10_000,
                    lastSeenUtcMs = now - 10_000,
                    confidence = 90,
                    expiresAtUtcMs = null,
                    tagsJson = "[]",
                    reference = null
                )
            )

            // 3. Dual-source indicator (user blocklist + enabled_sec_list): removing from user list MUST preserve MALICIOUS
            netWatchRepo.addUserBlockedDomain("dual-source.example", now)
            val dualInd = db.indicatorDao().findByTypeAndValue("DOMAIN", "dual-source.example")!!
            db.netWatchDao().upsertIndicatorSource(
                com.example.sentinel.data.local.db.entity.IndicatorSourceEntity(
                    indicatorId = dualInd.id,
                    listId = "enabled_sec_list",
                    firstSeenUtcMs = now,
                    lastSeenUtcMs = now,
                    confidence = 85,
                    expiresAtUtcMs = now + 3_600_000,
                    tagsJson = "[]",
                    reference = null
                )
            )

            val (userDomainsBefore, otherDomainsBefore) = netWatchRepo.getBlockedDomainsForPolicy()
            assertFalse(userDomainsBefore.contains("expired-threat.example"))
            assertFalse(otherDomainsBefore.contains("expired-threat.example"))
            assertFalse(otherDomainsBefore.contains("disabled-list.example"))
            assertTrue(userDomainsBefore.contains("dual-source.example"))

            assertTrue(repProvider.lookup("https://expired-threat.example/", "expired-threat.example", null).isEmpty())
            assertTrue(repProvider.lookup("https://disabled-list.example/", "disabled-list.example", null).isEmpty())
            assertTrue(repProvider.lookup("https://dual-source.example/", "dual-source.example", null).isNotEmpty())

            // Unblock from user list -> remaining enabled_sec_list keeps it MALICIOUS with confidence 85
            netWatchRepo.removeUserBlockedDomain(dualInd.id)
            val afterUnblock = db.indicatorDao().findByTypeAndValue("DOMAIN", "dual-source.example")!!
            assertEquals("MALICIOUS", afterUnblock.aggReputation)
            assertEquals(85, afterUnblock.aggConfidence)
            val (userAfter, otherAfter) = netWatchRepo.getBlockedDomainsForPolicy()
            assertFalse(userAfter.contains("dual-source.example"))
            assertTrue(otherAfter.contains("dual-source.example"))
        } finally {
            db.close()
        }
    }
}
