package com.example.sentinel.platform.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.example.MainActivity
import com.example.R
import com.example.SentinelApplication
import com.example.sentinel.domain.platform.NetWatchVpnSessionStatus
import com.example.sentinel.domain.platform.NetWatchVpnState
import com.example.sentinel.domain.repository.OperationHandle
import com.example.sentinel.engine.common.Ulid
import com.example.sentinel.engine.diagnostics.DiagnosticErrorCatalog
import com.example.sentinel.engine.diagnostics.DiagnosticLogLevel
import com.example.sentinel.engine.diagnostics.OperationTrigger
import com.example.sentinel.engine.diagnostics.OperationType
import com.example.sentinel.engine.model.SourceModule
import com.example.sentinel.engine.network.DnsBlocklistSnapshot
import com.example.sentinel.engine.network.DnsForwardOutcome
import com.example.sentinel.engine.network.DnsForwardingEngine
import com.example.sentinel.engine.network.DnsPolicyAction
import com.example.sentinel.engine.network.DnsUpstreamTransport
import com.example.sentinel.engine.network.IpUdpDnsCodec
import com.example.sentinel.engine.network.IpUdpDnsParseResult
import com.example.sentinel.engine.network.ParsedIpUdpDnsPacket
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Local split-DNS VpnService for SENTINEL NetWatch.
 *
 * Security & privacy invariants:
 * - Routes ONLY the single virtual DNS endpoint (10.215.173.2/32); all non-DNS traffic stays outside the TUN.
 * - Excludes SENTINEL itself via addDisallowedApplication(packageName) and protects upstream UDP sockets via protect().
 * - Enforces ONLY security-flagged domain blocks (never ads/trackers).
 * - Never claims per-app attribution (records honest SYSTEM_RESOLVER attribution).
 * - Never intercepts DoH, strict Private DNS (DoT), direct IP connections, or HTTPS payloads.
 */
class SentinelDnsVpnService : VpnService() {

    private val isStopping = AtomicBoolean(false)
    private var serviceScope: CoroutineScope? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunOutputStream: FileOutputStream? = null
    private val tunWriteLock = Any()

    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private val upstreamServersRef = AtomicReference<List<String>>(emptyList())
    private val blocklistRef = AtomicReference(DnsBlocklistSnapshot())
    private var activeSessionId: String? = null
    private var activeOperationHandle: OperationHandle? = null
    private var forwardingEngine: DnsForwardingEngine? = null
    private var tunLoopJob: Job? = null

    private data class PendingObservation(
        val id: String,
        val sessionId: String,
        val domain: String,
        val qtype: Int,
        val action: DnsPolicyAction,
        val matchedRule: String?,
        val observedAtUtcMs: Long
    )

    private var observationChannel: Channel<PendingObservation>? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnSession(endReason = "USER_STOPPED", targetState = NetWatchVpnState.STOPPED)
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                startVpnSession()
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onRevoke() {
        stopVpnSession(endReason = "SYSTEM_REVOKED", targetState = NetWatchVpnState.REVOKED)
        super.onRevoke()
    }

    override fun onDestroy() {
        if (!isStopping.get()) {
            stopVpnSession(endReason = "SERVICE_DESTROYED", targetState = NetWatchVpnState.STOPPED)
        }
        super.onDestroy()
    }

    private fun startVpnSession() {
        if (tunInterface != null && NetWatchVpnStateBus.status.value.state == NetWatchVpnState.RUNNING) {
            return
        }
        isStopping.set(false)
        ensureNotificationChannel()

        val notification = buildNotification(
            subtitle = "Starting local DNS-only monitor…"
        )
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (t: Throwable) {
            NetWatchVpnStateBus.set(
                NetWatchVpnSessionStatus(
                    state = NetWatchVpnState.ERROR,
                    errorMessage = "Android could not start the NetWatch foreground service: ${t::class.simpleName}."
                )
            )
            stopSelf()
            return
        }

        val container = (application as? SentinelApplication)?.container
        if (container == null) {
            NetWatchVpnStateBus.set(
                NetWatchVpnSessionStatus(
                    state = NetWatchVpnState.ERROR,
                    errorMessage = "Application container unavailable."
                )
            )
            stopSelf()
            return
        }

        if (prepare(this) != null) {
            NetWatchVpnStateBus.set(
                NetWatchVpnSessionStatus(
                    state = NetWatchVpnState.PERMISSION_REQUIRED,
                    errorMessage = "Android VPN permission is required before starting NetWatch."
                )
            )
            stopForegroundCompat()
            stopSelf()
            return
        }

        val startedAt = container.clock.nowUtcMs()
        val sessionId = Ulid.generate(startedAt)
        activeSessionId = sessionId

        NetWatchVpnStateBus.set(
            NetWatchVpnSessionStatus(
                state = NetWatchVpnState.STARTING,
                sessionId = sessionId,
                activeSinceUtcMs = startedAt
            )
        )

        // Read upstream DNS BEFORE bringing up TUN so we capture underlying Wi-Fi/cellular DNS
        refreshUpstreamDnsAndCoverage()

        val established = try {
            val builder = Builder()
                .setSession("SENTINEL NetWatch DNS")
                .setMtu(1500)
                .addAddress(DnsForwardingEngine.VIRTUAL_TUN_IPV4, 32)
                .addDnsServer(DnsForwardingEngine.VIRTUAL_DNS_IPV4)
                .addRoute(DnsForwardingEngine.VIRTUAL_DNS_IPV4, 32)
                .allowBypass()

            runCatching { builder.addDisallowedApplication(packageName) }
            builder.establish()
        } catch (t: Throwable) {
            null
        }

        if (established == null) {
            NetWatchVpnStateBus.set(
                NetWatchVpnSessionStatus(
                    state = NetWatchVpnState.ERROR,
                    errorMessage = "Android could not establish the local DNS TUN interface (another VPN may be active or permission was revoked)."
                )
            )
            stopForegroundCompat()
            stopSelf()
            return
        }

        tunInterface = established
        tunOutputStream = FileOutputStream(established.fileDescriptor)

        val scope = CoroutineScope(SupervisorJob() + container.dispatchers.io)
        serviceScope = scope

        val engine = DnsForwardingEngine(
            upstreamTransport = ProtectedUdpDnsTransport(),
            clock = container.clock
        )
        forwardingEngine = engine

        val obsChannel = Channel<PendingObservation>(
            capacity = 128,
            onBufferOverflow = BufferOverflow.DROP_OLDEST
        )
        observationChannel = obsChannel

        registerNetworkCallback()

        val currentUpstreams = upstreamServersRef.get()
        NetWatchVpnStateBus.update {
            it.copy(
                state = NetWatchVpnState.RUNNING,
                sessionId = sessionId,
                activeSinceUtcMs = startedAt,
                activeUpstreamDns = currentUpstreams,
                errorMessage = null
            )
        }
        updateNotification("Monitoring local UDP DNS · 0 blocked")

        // 1. Record session start & observability operation
        scope.launch {
            activeOperationHandle = container.diagnosticsRepository.startOperation(
                operationType = OperationType.NETWATCH_SESSION,
                sourceModule = SourceModule.NETWORK,
                trigger = OperationTrigger.USER_ACTION,
                subjectKind = "MONITOR_SESSION",
                subjectId = sessionId,
                summaryCode = "NETWATCH_VPN_STARTED",
                summaryText = "Local DNS VPN monitoring session started."
            )
            runCatching {
                container.netWatchRepository.recordMonitorSessionStart(
                    sessionId = sessionId,
                    startedAtUtcMs = startedAt,
                    mode = "LIVE_DNS_VPN"
                )
            }
            runCatching {
                container.auditLogRepository.append(
                    actor = "USER",
                    action = "NETWATCH_VPN_STARTED",
                    targetKind = "MONITOR_SESSION",
                    targetId = sessionId
                )
            }
        }

        // 2. Keep blocklist snapshot live-synced with Room
        scope.launch {
            container.netWatchRepository.observeSecurityBlocklist().collectLatest {
                val (userBlocked, secBlocked) = runCatching {
                    container.netWatchRepository.getBlockedDomainsForPolicy()
                }.getOrDefault(emptySet<String>() to emptySet())
                blocklistRef.set(
                    DnsBlocklistSnapshot(
                        userBlockedDomains = userBlocked,
                        securityIndicatorDomains = secBlocked
                    )
                )
                engine.clearCache()
            }
        }

        // 3. Persist DNS observations asynchronously without blocking TUN loop
        scope.launch {
            for (obs in obsChannel) {
                runCatching {
                    container.netWatchRepository.recordLiveDnsObservation(
                        id = obs.id,
                        sessionId = obs.sessionId,
                        domainNorm = obs.domain,
                        qtype = obs.qtype,
                        action = obs.action,
                        matchedRule = obs.matchedRule,
                        observedAtUtcMs = obs.observedAtUtcMs,
                        attribution = "SYSTEM_RESOLVER"
                    )
                }
            }
        }

        // 4. Start non-blocking TUN packet reader loop
        tunLoopJob = scope.launch {
            runTunLoop(established, sessionId, engine, obsChannel, container)
        }
    }

    private suspend fun runTunLoop(
        tun: ParcelFileDescriptor,
        sessionId: String,
        engine: DnsForwardingEngine,
        obsChannel: Channel<PendingObservation>,
        container: com.example.sentinel.di.SentinelAppContainer
    ) {
        val input = FileInputStream(tun.fileDescriptor)
        val buffer = ByteArray(4096)
        try {
            while (serviceScope?.isActive == true && !isStopping.get()) {
                val bytesRead = try {
                    input.read(buffer)
                } catch (_: Throwable) {
                    if (isStopping.get()) break
                    -1
                }
                if (bytesRead <= 0) {
                    if (bytesRead < 0) break
                    continue
                }
                val packetCopy = buffer.copyOf(bytesRead)
                when (val parsed = IpUdpDnsCodec.parseTunPacket(packetCopy, bytesRead)) {
                    is IpUdpDnsParseResult.ValidDnsQuery -> {
                        serviceScope?.launch {
                            handleDnsQuery(parsed.packet, sessionId, engine, obsChannel, container)
                        }
                    }
                    is IpUdpDnsParseResult.UnsupportedTcpDns -> {
                        NetWatchVpnStateBus.update {
                            it.copy(tcpDnsUnsupportedCount = it.tcpDnsUnsupportedCount + 1)
                        }
                    }
                    is IpUdpDnsParseResult.Ignored -> Unit
                }
            }
        } catch (_: CancellationException) {
            // Expected on stop
        } catch (t: Throwable) {
            if (!isStopping.get()) {
                runCatching {
                    container.diagnosticsRepository.log(
                        level = DiagnosticLogLevel.ERROR,
                        component = "netwatch.vpn",
                        code = DiagnosticErrorCatalog.NETWATCH_DNS_UPSTREAM_FAILED,
                        message = "TUN read loop terminated unexpectedly: ${t::class.simpleName}",
                        operationId = activeOperationHandle?.operationId,
                        traceId = activeOperationHandle?.traceId
                    )
                }
                stopVpnSession(endReason = "TUN_READ_ERROR", targetState = NetWatchVpnState.ERROR)
            }
        } finally {
            runCatching { input.close() }
        }
    }

    private suspend fun handleDnsQuery(
        request: ParsedIpUdpDnsPacket,
        sessionId: String,
        engine: DnsForwardingEngine,
        obsChannel: Channel<PendingObservation>,
        container: com.example.sentinel.di.SentinelAppContainer
    ) {
        val upstreams = upstreamServersRef.get().ifEmpty {
            refreshUpstreamDnsAndCoverage()
            upstreamServersRef.get()
        }
        val outcome = engine.processQuery(
            queryPayload = request.dnsPayload,
            blocklist = blocklistRef.get(),
            upstreamServers = upstreams
        )

        val now = container.clock.nowUtcMs()
        when (outcome) {
            is DnsForwardOutcome.Blocked -> {
                writeTunResponse(request, outcome.responsePayload)
                var blockedCount = 0
                NetWatchVpnStateBus.update {
                    blockedCount = it.queriesBlocked + 1
                    it.copy(
                        queriesObserved = it.queriesObserved + 1,
                        queriesBlocked = blockedCount,
                        lastQueriedDomain = outcome.domain
                    )
                }
                updateNotification("Monitoring local UDP DNS · $blockedCount blocked")
                obsChannel.trySend(
                    PendingObservation(
                        id = Ulid.generate(now),
                        sessionId = sessionId,
                        domain = outcome.domain,
                        qtype = outcome.qtype,
                        action = outcome.decision.action,
                        matchedRule = outcome.decision.matchedRule,
                        observedAtUtcMs = now
                    )
                )
            }
            is DnsForwardOutcome.CachedAllowed -> {
                writeTunResponse(request, outcome.responsePayload)
                NetWatchVpnStateBus.update {
                    it.copy(
                        queriesObserved = it.queriesObserved + 1,
                        lastQueriedDomain = outcome.domain
                    )
                }
                obsChannel.trySend(
                    PendingObservation(
                        id = Ulid.generate(now),
                        sessionId = sessionId,
                        domain = outcome.domain,
                        qtype = outcome.qtype,
                        action = DnsPolicyAction.ALLOW,
                        matchedRule = null,
                        observedAtUtcMs = now
                    )
                )
            }
            is DnsForwardOutcome.ForwardedAllowed -> {
                writeTunResponse(request, outcome.responsePayload)
                NetWatchVpnStateBus.update {
                    it.copy(
                        queriesObserved = it.queriesObserved + 1,
                        lastQueriedDomain = outcome.domain
                    )
                }
                obsChannel.trySend(
                    PendingObservation(
                        id = Ulid.generate(now),
                        sessionId = sessionId,
                        domain = outcome.domain,
                        qtype = outcome.qtype,
                        action = DnsPolicyAction.ALLOW,
                        matchedRule = null,
                        observedAtUtcMs = now
                    )
                )
            }
            is DnsForwardOutcome.UpstreamFailed -> {
                outcome.fallbackResponsePayload?.let { servfail ->
                    writeTunResponse(request, servfail)
                }
                NetWatchVpnStateBus.update {
                    it.copy(
                        queriesObserved = it.queriesObserved + 1,
                        upstreamFailures = it.upstreamFailures + 1,
                        lastQueriedDomain = outcome.domain
                    )
                }
            }
            is DnsForwardOutcome.Dropped -> Unit
        }
    }

    private fun writeTunResponse(request: ParsedIpUdpDnsPacket, dnsResponse: ByteArray) {
        val frame = IpUdpDnsCodec.buildResponseFrame(request, dnsResponse) ?: return
        synchronized(tunWriteLock) {
            runCatching {
                tunOutputStream?.write(frame)
            }
        }
    }

    private fun stopVpnSession(endReason: String, targetState: NetWatchVpnState) {
        if (!isStopping.compareAndSet(false, true)) return

        unregisterNetworkCallback()
        tunLoopJob?.cancel()
        tunLoopJob = null

        synchronized(tunWriteLock) {
            runCatching { tunOutputStream?.close() }
            tunOutputStream = null
        }
        runCatching { tunInterface?.close() }
        tunInterface = null

        observationChannel?.close()
        observationChannel = null

        val finishedSessionId = activeSessionId
        activeSessionId = null
        val opHandle = activeOperationHandle
        activeOperationHandle = null

        val prevStatus = NetWatchVpnStateBus.status.value
        NetWatchVpnStateBus.set(
            prevStatus.copy(
                state = targetState,
                errorMessage = if (targetState == NetWatchVpnState.REVOKED) {
                    "Local DNS VPN was revoked by Android or replaced by another VPN."
                } else if (targetState == NetWatchVpnState.ERROR) {
                    prevStatus.errorMessage ?: "Local DNS VPN stopped due to a TUN read error."
                } else {
                    null
                }
            )
        )

        val container = (application as? SentinelApplication)?.container
        if (container != null && finishedSessionId != null) {
            val cleanupScope = CoroutineScope(SupervisorJob() + container.dispatchers.io)
            cleanupScope.launch {
                val endedAt = container.clock.nowUtcMs()
                runCatching {
                    container.netWatchRepository.recordMonitorSessionEnd(
                        sessionId = finishedSessionId,
                        endedAtUtcMs = endedAt,
                        endReason = endReason
                    )
                }
                runCatching {
                    container.auditLogRepository.append(
                        actor = if (targetState == NetWatchVpnState.REVOKED) "SYSTEM" else "USER",
                        action = if (targetState == NetWatchVpnState.REVOKED) "NETWATCH_VPN_REVOKED" else "NETWATCH_VPN_STOPPED",
                        targetKind = "MONITOR_SESSION",
                        targetId = finishedSessionId
                    )
                }
                if (opHandle != null) {
                    runCatching {
                        container.diagnosticsRepository.completeOperation(
                            handle = opHandle,
                            summaryCode = "NETWATCH_VPN_$endReason",
                            summaryText = "Local DNS VPN session ended ($endReason · ${prevStatus.queriesObserved} observed, ${prevStatus.queriesBlocked} blocked).",
                            checksRunCount = prevStatus.queriesObserved,
                            findingsCount = prevStatus.queriesBlocked
                        )
                    }
                }
            }
        }

        serviceScope?.cancel()
        serviceScope = null

        stopForegroundCompat()
        stopSelf()
    }

    private fun refreshUpstreamDnsAndCoverage() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val candidates = mutableListOf<String>()
        var warning: String? = null

        @Suppress("DEPRECATION")
        val allNetworks = runCatching { cm.allNetworks }.getOrDefault(emptyArray())
        for (net in allNetworks) {
            val caps = runCatching { cm.getNetworkCapabilities(net) }.getOrNull() ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
            val lp = runCatching { cm.getLinkProperties(net) }.getOrNull() ?: continue
            lp.dnsServers.forEach { addr ->
                addr.hostAddress?.let { candidates.add(it) }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && lp.isPrivateDnsActive) {
                val host = lp.privateDnsServerName
                warning = if (!host.isNullOrBlank()) {
                    "Strict Private DNS ($host) is enabled. System DNS-over-TLS queries bypass local UDP DNS inspection."
                } else {
                    "Opportunistic Private DNS is active; encrypted DoT queries may bypass local UDP DNS inspection."
                }
            }
        }

        val sanitized = DnsForwardingEngine.sanitizeUpstreams(candidates)
        upstreamServersRef.set(sanitized)
        NetWatchVpnStateBus.update {
            it.copy(
                activeUpstreamDns = sanitized,
                coverageWarning = warning
            )
        }
    }

    private fun registerNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                refreshUpstreamDnsAndCoverage()
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                refreshUpstreamDnsAndCoverage()
            }

            override fun onLost(network: Network) {
                refreshUpstreamDnsAndCoverage()
            }
        }
        networkCallback = cb
        runCatching { cm.registerNetworkCallback(request, cb) }
    }

    private fun unregisterNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val cb = networkCallback ?: return
        networkCallback = null
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private inner class ProtectedUdpDnsTransport : DnsUpstreamTransport {
        override suspend fun forward(
            upstreamIp: String,
            queryBytes: ByteArray,
            timeoutMs: Long
        ): ByteArray? = withContext(Dispatchers.IO) {
            var socket: DatagramSocket? = null
            try {
                socket = DatagramSocket()
                if (!protect(socket)) {
                    return@withContext null
                }
                socket.soTimeout = timeoutMs.coerceIn(500L, 5_000L).toInt()
                val address = InetAddress.getByName(upstreamIp)
                socket.connect(address, 53)
                val sendPacket = DatagramPacket(queryBytes, queryBytes.size)
                socket.send(sendPacket)

                val recvBuf = ByteArray(4096)
                val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
                socket.receive(recvPacket)
                recvBuf.copyOf(recvPacket.length)
            } catch (_: Throwable) {
                null
            } finally {
                runCatching { socket?.close() }
            }
        }
    }

    private fun ensureNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "NetWatch local DNS monitor",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Persistent status notification while SENTINEL local DNS VPN monitoring is active."
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(subtitle: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            100,
            openIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = Intent(this, SentinelDnsVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            101,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("SENTINEL NetWatch active")
            .setContentText(subtitle)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openPi)
            .addAction(0, "Stop monitoring", stopPi)
            .build()
    }

    private fun updateNotification(subtitle: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        runCatching { nm.notify(NOTIFICATION_ID, buildNotification(subtitle)) }
    }

    private fun stopForegroundCompat() {
        runCatching {
            stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    companion object {
        const val ACTION_START = "com.example.sentinel.vpn.ACTION_START"
        const val ACTION_STOP = "com.example.sentinel.vpn.ACTION_STOP"
        private const val CHANNEL_ID = "sentinel_netwatch_vpn"
        private const val NOTIFICATION_ID = 4103
    }
}
