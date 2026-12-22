package dev.pvk.pixelvpnkit.control

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import dev.pvk.pixelvpnkit.R
import dev.pvk.pixelvpnkit.data.AppLog
import io.github.muntashirakon.adb.AbsAdbConnectionManager
import io.github.muntashirakon.adb.AdbAuthenticationFailedException
import io.github.muntashirakon.adb.AdbPairingRequiredException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.security.PrivateKey
import java.security.cert.Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException

data class WifiAdbPairResult(
    val ok: Boolean,
    val message: String
)

private class PvkAdbConnectionManager(
    private val identity: AdbIdentity
) : AbsAdbConnectionManager() {

    init {
        api = Build.VERSION.SDK_INT
        setTimeout(4, TimeUnit.SECONDS)
        isThrowOnUnauthorised = true
    }

    override fun getPrivateKey(): PrivateKey = identity.privateKey
    override fun getCertificate(): Certificate = identity.certificate
    override fun getDeviceName(): String = identity.deviceName
}

/**
 * Built-in Native Android 11+ Wireless ADB client (SPAKE2 pairing + TLS 1.3 + mDNS).
 * Zero external Shizuku dependency! Executes ADB shell (UID 2000) commands on localhost
 * even while screen is OFF and device is PIN-locked.
 */
class NativeWifiAdbClient private constructor(private val appContext: Context) : RecoveryExecutor {

    override val name: String = "Native-WiFi-ADB"

    private val identity: AdbIdentity by lazy { AdbIdentityStore.loadOrCreate(appContext.filesDir) }
    private val manager: PvkAdbConnectionManager by lazy { PvkAdbConnectionManager(identity) }
    val mdns: AdbMdnsDiscovery = AdbMdnsDiscovery(appContext)
    private val ioMutex = Mutex()

    @Volatile
    private var connectedCached: Boolean = false
    @Volatile
    private var lastError: String = ""
    @Volatile
    private var lastConnectedEndpoint: String = ""
    @Volatile
    private var discoveredTileComponent: String? = null

    private val wifiNetworks = ConcurrentHashMap.newKeySet<Network>()
    private val _wifiConnected = MutableStateFlow(queryWifiConnectedSync(appContext))
    val wifiConnected: StateFlow<Boolean> = _wifiConnected.asStateFlow()

    init {
        registerWifiMonitor()
    }

    private fun registerWifiMonitor() {
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                wifiNetworks.add(network)
                val wasConnected = _wifiConnected.value
                _wifiConnected.value = true
                if (!wasConnected || mdns.connectEndpoint.value == null) {
                    mdns.restartConnectDiscovery()
                }
            }

            override fun onLost(network: Network) {
                wifiNetworks.remove(network)
                val stillWifi = wifiNetworks.isNotEmpty() || queryWifiConnectedSync(appContext)
                _wifiConnected.value = stillWifi
                if (!stillWifi) {
                    onWifiLost()
                }
            }
        }
        runCatching { cm.registerNetworkCallback(req, cb) }
    }

    private fun onWifiLost() {
        connectedCached = false
        lastError = appContext.getString(R.string.err_wifi_required_for_adb)
        @Suppress("OPT_IN_USAGE")
        GlobalScope.launch(Dispatchers.IO) {
            runCatching { manager.disconnect() }
        }
    }

    fun isWifiAvailable(): Boolean {
        val live = queryWifiConnectedSync(appContext)
        if (_wifiConnected.value != live) {
            _wifiConnected.value = live
            if (!live) onWifiLost()
        }
        return live
    }

    fun startDiscovery() {
        if (isWifiAvailable()) {
            if (mdns.connectEndpoint.value == null) {
                mdns.restartConnectDiscovery()
            } else {
                mdns.startConnectDiscovery()
            }
        }
    }

    fun startPairingDiscovery() {
        if (isWifiAvailable()) {
            mdns.startPairingDiscovery()
        }
    }

    fun stopPairingDiscovery() {
        mdns.stopPairingDiscovery()
    }

    fun isPaired(): Boolean = AdbIdentityStore.isPaired(appContext.filesDir)

    /** Lock-free cached connection state so calling on the Main UI thread can never block/ANR. */
    fun isConnected(): Boolean = connectedCached && _wifiConnected.value

    suspend fun pair(host: String, port: Int, pairingCode: String): WifiAdbPairResult =
        withContext(Dispatchers.IO) {
            if (!isWifiAvailable()) {
                val msg = appContext.getString(R.string.err_wifi_required_for_adb)
                lastError = msg
                return@withContext WifiAdbPairResult(false, msg)
            }
            val cleanHost = host.trim().ifEmpty { "127.0.0.1" }
            val cleanCode = pairingCode.trim()
            if (port !in 1..65535 || cleanCode.length < 4) {
                return@withContext WifiAdbPairResult(false, "Invalid pairing port ($port) or code")
            }

            // Always prefer loopback first so active VPN (ipsecXX) cannot blackhole LAN IP traffic.
            val hostCandidates = listOf("127.0.0.1", cleanHost).distinct()
            val targetHost = hostCandidates.firstOrNull { isTcpPortReachable(it, port, 1_500) }
            if (targetHost == null) {
                lastError = "Pairing port unreachable ($cleanHost:$port)"
                AppLog.w("WifiAdb", lastError)
                return@withContext WifiAdbPairResult(false, "Pairing port unreachable ($port); keep pairing dialog open")
            }

            AppLog.i("WifiAdb", "Pairing with $targetHost:$port ...")
            // Use an isolated manager instance so an in-flight shell/connect call can never deadlock pairing,
            // and bound the blocking PairingConnectionCtx handshake with a strict timeout.
            val resultDeferred = CompletableDeferred<Result<Boolean>>()
            val worker = Thread({
                try {
                    val pairManager = PvkAdbConnectionManager(identity)
                    resultDeferred.complete(Result.success(pairManager.pair(targetHost, port, cleanCode)))
                } catch (t: Throwable) {
                    resultDeferred.complete(Result.failure(t))
                }
            }, "pvk-adb-pair").apply { isDaemon = true }
            worker.start()

            val outcome = withTimeoutOrNull(6_000L) { resultDeferred.await() }
            if (outcome == null) {
                worker.interrupt()
                lastError = "Pairing timed out ($targetHost:$port)"
                AppLog.w("WifiAdb", lastError)
                return@withContext WifiAdbPairResult(false, "Pairing timed out; re-open pairing code dialog and try again")
            }

            outcome.fold(
                onSuccess = { ok ->
                    if (ok) {
                        AdbIdentityStore.markPaired(appContext.filesDir, true)
                        lastError = ""
                        AppLog.i("WifiAdb", "Pairing succeeded! Identity stored permanently.")
                        // Trigger background connection without blocking the BroadcastReceiver reply.
                        @Suppress("OPT_IN_USAGE")
                        GlobalScope.launch(Dispatchers.IO) {
                            runCatching {
                                startDiscovery()
                                delay(400)
                                ioMutex.withLock {
                                    runCatching { manager.disconnect() }
                                    connectedCached = false
                                    connectLocked(manualPort = null)
                                }
                            }
                        }
                        WifiAdbPairResult(true, "Paired! Connecting to Wireless ADB…")
                    } else {
                        lastError = "Pairing returned false"
                        AppLog.w("WifiAdb", lastError)
                        WifiAdbPairResult(false, "Pairing rejected (check 6-digit code & port)")
                    }
                },
                onFailure = { e ->
                    lastError = "${e.javaClass.simpleName}: ${e.message}"
                    AppLog.e("WifiAdb", "Pairing failed", e)
                    WifiAdbPairResult(false, "Pairing error: ${e.message}")
                }
            )
        }

    suspend fun testShellConnection(manualPort: Int? = null): WifiAdbPairResult =
        withContext(Dispatchers.IO) {
            if (!isWifiAvailable()) {
                val msg = appContext.getString(R.string.err_wifi_required_for_adb)
                lastError = msg
                return@withContext WifiAdbPairResult(false, msg)
            }
            val out = execShell("id && dumpsys vpn_management | head -n 5", manualPort)
            if (out == null && mdns.connectEndpoint.value == null) {
                mdns.restartConnectDiscovery()
            }
            if (out == null) {
                WifiAdbPairResult(false, lastError.ifEmpty { "Unable to connect Wireless ADB" })
            } else {
                WifiAdbPairResult(true, out.trim())
            }
        }

    suspend fun execShell(command: String, manualPort: Int? = null, timeoutMs: Long = 6_000L): String? =
        withContext(Dispatchers.IO) {
            if (!isWifiAvailable()) {
                connectedCached = false
                lastError = appContext.getString(R.string.err_wifi_required_for_adb)
                return@withContext null
            }
            withTimeoutOrNull(timeoutMs + 3_000L) {
                ioMutex.withLock {
                    if (!connectLocked(manualPort)) {
                        return@withLock null
                    }
                    var streamRef: io.github.muntashirakon.adb.AdbStream? = null
                    @Suppress("OPT_IN_USAGE")
                    val killerJob = GlobalScope.launch(Dispatchers.IO) {
                        delay(timeoutMs)
                        val s = streamRef
                        if (s != null && !s.isClosed) {
                            AppLog.w("WifiAdb", "Shell command timed out after ${timeoutMs}ms; closing stream")
                            runCatching { s.close() }
                        } else {
                            AppLog.w("WifiAdb", "Shell openStream timed out after ${timeoutMs}ms; resetting ADB connection")
                            connectedCached = false
                            runCatching { manager.disconnect() }
                        }
                    }
                    try {
                        // Append a deterministic EOF sentinel to avoid libadb-android 3.1.1's AdbStream.read()
                        // mPendingClose deadlock when remote adbd sends WRTE followed immediately by CLSE.
                        val sentinel = "__PVK_EOF_${System.nanoTime()}__"
                        val stream = manager.openStream("shell:( $command ) 2>&1; echo $sentinel")
                        streamRef = stream
                        val sb = StringBuilder()
                        try {
                            val input = stream.openInputStream()
                            val buf = ByteArray(4096)
                            var total = 0
                            while (total < 32768) {
                                val n = try {
                                    input.read(buf)
                                } catch (e: IOException) {
                                    if (stream.isClosed || e.message?.contains("Stream closed", ignoreCase = true) == true) {
                                        break
                                    }
                                    throw e
                                }
                                if (n < 0) break
                                sb.append(String(buf, 0, n, Charsets.UTF_8))
                                total += n
                                val idx = sb.indexOf(sentinel)
                                if (idx >= 0) {
                                    sb.setLength(idx)
                                    break
                                }
                            }
                        } finally {
                            killerJob.cancel()
                            runCatching { stream.close() }
                        }
                        connectedCached = true
                        lastError = ""
                        return@withLock sb.toString()
                    } catch (e: Exception) {
                        killerJob.cancel()
                        connectedCached = false
                        lastError = "${e.javaClass.simpleName}: ${e.message}"
                        AppLog.w("WifiAdb", "execShell failed, resetting connection: $lastError")
                        runCatching { manager.disconnect() }
                        return@withLock null
                    }
                }
            }
        }

    private fun isTcpPortReachable(host: String, port: Int, timeoutMs: Int = 1_500): Boolean {
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(host, port), timeoutMs)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun connectLocked(manualPort: Int?): Boolean {
        if (!isWifiAvailable()) {
            connectedCached = false
            lastError = appContext.getString(R.string.err_wifi_required_for_adb)
            return false
        }
        if (connectedCached && manager.isConnected) return true

        val candidates = buildList {
            if (manualPort != null && manualPort in 1..65535) {
                add("127.0.0.1" to manualPort)
            }
            mdns.connectEndpoint.value?.let { ep ->
                // Prefer loopback first so active VPN cannot blackhole LAN IP traffic
                add("127.0.0.1" to ep.port)
                if (ep.host != "127.0.0.1") add(ep.host to ep.port)
            }
        }.distinct()

        for ((host, port) in candidates) {
            if (!isTcpPortReachable(host, port, 1_500)) {
                lastError = "Connection refused/timeout ($host:$port)"
                continue
            }
            try {
                if (manager.connect(host, port)) {
                    connectedCached = true
                    lastConnectedEndpoint = "$host:$port"
                    AdbIdentityStore.markPaired(appContext.filesDir, true)
                    lastError = ""
                    AppLog.i("WifiAdb", "Connected to Wireless ADB at $lastConnectedEndpoint")
                    return true
                }
            } catch (e: AdbPairingRequiredException) {
                connectedCached = false
                lastError = "Pairing required (re-pair with 6-digit code)"
                AdbIdentityStore.markPaired(appContext.filesDir, false)
                AppLog.w("WifiAdb", lastError)
                return false
            } catch (e: AdbAuthenticationFailedException) {
                connectedCached = false
                lastError = "ADB authorization revoked; please re-pair"
                AdbIdentityStore.markPaired(appContext.filesDir, false)
                AppLog.w("WifiAdb", lastError)
                return false
            } catch (e: SSLException) {
                connectedCached = false
                lastError = "TLS pairing rejected (${e.message}); please re-pair"
                AdbIdentityStore.markPaired(appContext.filesDir, false)
                AppLog.w("WifiAdb", lastError)
                return false
            } catch (e: Exception) {
                connectedCached = false
                lastError = "${e.javaClass.simpleName}: ${e.message}"
            }
        }

        // Only use libadb built-in mDNS fallback when we had no discovered connect endpoint yet
        if (candidates.isNotEmpty() || !isWifiAvailable()) {
            if (!isWifiAvailable()) {
                connectedCached = false
                lastError = appContext.getString(R.string.err_wifi_required_for_adb)
            }
            return false
        }
        try {
            if (manager.connectTls(appContext, 2_500L)) {
                connectedCached = true
                lastConnectedEndpoint = "auto-tls"
                AdbIdentityStore.markPaired(appContext.filesDir, true)
                lastError = ""
                AppLog.i("WifiAdb", "Connected to Wireless ADB via connectTls auto-discovery")
                return true
            }
        } catch (e: AdbPairingRequiredException) {
            connectedCached = false
            lastError = "Pairing required"
            AdbIdentityStore.markPaired(appContext.filesDir, false)
            return false
        } catch (e: AdbAuthenticationFailedException) {
            connectedCached = false
            lastError = "ADB authorization revoked; please re-pair"
            AdbIdentityStore.markPaired(appContext.filesDir, false)
            AppLog.w("WifiAdb", lastError)
            return false
        } catch (e: SSLException) {
            connectedCached = false
            lastError = "TLS pairing rejected (${e.message}); please re-pair"
            AdbIdentityStore.markPaired(appContext.filesDir, false)
            AppLog.w("WifiAdb", lastError)
            return false
        } catch (e: Exception) {
            connectedCached = false
            lastError = "${e.javaClass.simpleName}: ${e.message}"
        }
        return false
    }

    override fun isReady(): Boolean {
        if (!isWifiAvailable()) return false
        if (isConnected()) return true
        return isPaired() && (mdns.connectEndpoint.value != null)
    }

    override fun statusSummary(): String {
        if (!isWifiAvailable()) {
            return appContext.getString(R.string.wifi_adb_not_on_wifi)
        }
        val ep = mdns.connectEndpoint.value
        return when {
            isConnected() -> appContext.getString(R.string.wifi_adb_connected)
            !isPaired() -> if (ep != null) {
                appContext.getString(R.string.wifi_adb_unpaired)
            } else {
                appContext.getString(R.string.wifi_adb_unpaired_hint)
            }
            ep != null -> appContext.getString(R.string.wifi_adb_paired)
            else -> appContext.getString(R.string.wifi_adb_paired_hint)
        }
    }

    override suspend fun isWildlifeVpnOwner(): Boolean? {
        // Only read the top 8 lines (~500 bytes) instead of full 60KB+ event history
        val dump = execShell("dumpsys vpn_management | head -n 8") ?: return null
        if (dump.isBlank() || dump.contains("Can't find service")) return null
        return WildlifeConstants.parseWildlifeOwnerFromVpnManagement(dump)
    }

    /**
     * Primary reconnect path: opens Quick Settings ONCE, toggles OFF (if active) with closed-loop check,
     * settles briefly while keeping wildlife warm & bound, then toggles ON in the SAME shade before collapsing.
     */
    override suspend fun softReconnect(tileComponent: String): Boolean {
        val comp = resolveTileComponent(tileComponent)
        val currentlyActive = isWildlifeVpnOwner()
        AppLog.i("WifiAdb", "Single-shade reconnect via QS tile ($comp, currentlyActive=$currentlyActive)")
        if (execShell("cmd statusbar expand-settings-instant") == null) {
            AppLog.w("WifiAdb", "Failed to expand Quick Settings shade")
            return false
        }
        try {
            if (currentlyActive != false) {
                val offOk = toggleTileWithinOpenShade(comp, wantActive = false, confirmTimeoutMs = 3_500L)
                if (!offOk) {
                    AppLog.w("WifiAdb", "Single-shade toggle OFF did not confirm inactive")
                    return false
                }
                // Brief settle so wildlife finishes stop ppn. & DB state update while staying warm/bound
                delay(650)
            }
            return toggleTileWithinOpenShade(comp, wantActive = true, confirmTimeoutMs = 5_000L)
        } finally {
            delay(200)
            execShell("cmd statusbar collapse-instant")
        }
    }

    override suspend fun disconnectWildlife(tileComponent: String): Boolean {
        val currentlyActive = isWildlifeVpnOwner()
        if (currentlyActive == false) {
            AppLog.i("WifiAdb", "Google VPN is already disconnected")
            return true
        }
        val comp = resolveTileComponent(tileComponent)
        AppLog.i("WifiAdb", "Disconnecting Google VPN via readiness-checked QS tile ($comp)")
        return ensureWildlifeTileState(comp, wantActive = false, confirmTimeoutMs = 3_500L)
    }

    /**
     * Hard escalation reconnect path: used only when single-shade warm softReconnect fails
     * or on repeated recovery failures. Toggles OFF if active, force-stops wildlife, waits for
     * SystemUI TileLifecycleManager to release the old binder, then toggles ON with 6s confirmation.
     */
    override suspend fun forceRestartWildlife(tileComponent: String): Boolean {
        val comp = resolveTileComponent(tileComponent)
        AppLog.w("WifiAdb", "Escalating to am force-stop + cold toggle ON ($comp)")
        if (isWildlifeVpnOwner() == true) {
            ensureWildlifeTileState(comp, wantActive = false, confirmTimeoutMs = 3_500L)
        }
        execShell("am force-stop ${WildlifeConstants.PACKAGE_NAME}")
        // Give SystemUI TileLifecycleManager time to tear down the old process binder cleanly
        delay(1_200)

        return ensureWildlifeTileState(comp, wantActive = true, confirmTimeoutMs = 6_000L)
    }

    /**
     * Expands Quick Settings once, toggles tile to desired state with readiness + closed-loop check,
     * and collapses Quick Settings in finally.
     */
    private suspend fun ensureWildlifeTileState(
        comp: String,
        wantActive: Boolean,
        confirmTimeoutMs: Long
    ): Boolean {
        if (execShell("cmd statusbar expand-settings-instant") == null) {
            AppLog.w("WifiAdb", "Failed to expand Quick Settings shade")
            return false
        }
        try {
            return toggleTileWithinOpenShade(comp, wantActive, confirmTimeoutMs)
        } finally {
            delay(200)
            execShell("cmd statusbar collapse-instant")
        }
    }

    private suspend fun toggleTileWithinOpenShade(
        comp: String,
        wantActive: Boolean,
        confirmTimeoutMs: Long
    ): Boolean {
        val label = if (wantActive) "ON" else "OFF"
        for (attempt in 1..2) {
            val readyStatus = waitForTileReady(comp, timeoutMs = if (attempt == 1) 3_500L else 2_000L)
            val vpnActiveNow = isWildlifeVpnOwner()

            // Idempotency check before clicking so we never accidentally flip the wrong way
            if (!wantActive && vpnActiveNow == false && (readyStatus == null || !readyStatus.isActive)) {
                AppLog.i("WifiAdb", "Tile/VPN already OFF before click; skipping toggle")
                return true
            }
            if (wantActive && vpnActiveNow == true && readyStatus?.isActive == true) {
                AppLog.i("WifiAdb", "Tile/VPN already ON before click; skipping toggle")
                return true
            }

            val beforeSecLabel = readyStatus?.secondaryLabel.orEmpty()
            AppLog.i(
                "WifiAdb",
                "Clicking QS tile -> $label (attempt $attempt/2, tileState=${readyStatus?.state}, label='$beforeSecLabel', vpnActive=$vpnActiveNow)"
            )
            if (execShell("cmd statusbar click-tile $comp") == null) {
                AppLog.w("WifiAdb", "click-tile shell failed on attempt $attempt")
                continue
            }

            val confirmed = waitForPostClickConfirmation(
                comp = comp,
                wantActive = wantActive,
                beforeSecondaryLabel = beforeSecLabel,
                timeoutMs = confirmTimeoutMs
            )
            if (confirmed) {
                AppLog.i("WifiAdb", "Closed-loop confirmed Google VPN -> $label (attempt $attempt)")
                return true
            }
            AppLog.w("WifiAdb", "Post-click check did not confirm $label on attempt $attempt/2")
        }
        return false
    }

    private suspend fun waitForTileReady(comp: String, timeoutMs: Long): QsTileStatus? {
        val deadline = System.currentTimeMillis() + timeoutMs
        val shortClass = comp.substringAfterLast('.')
        var lastStatus: QsTileStatus? = null
        val startMs = System.currentTimeMillis()
        while (System.currentTimeMillis() < deadline) {
            val out = execShell(
                "dumpsys activity services $comp 2>/dev/null | grep -m1 ConnectionRecord; " +
                    "echo '---QS---'; " +
                    "dumpsys activity service com.android.systemui/.SystemUIService QSTileHost 2>/dev/null | grep $shortClass"
            )
            val parts = out?.split("---QS---", limit = 2)
            val svcDump = parts?.getOrNull(0).orEmpty()
            val tileDump = parts?.getOrNull(1).orEmpty()

            val bound = WildlifeConstants.parseTileServiceBound(svcDump)
            val status = WildlifeConstants.parseQsTileStatus(tileDump)
            if (status != null) lastStatus = status

            val elapsed = System.currentTimeMillis() - startMs
            if (bound && status != null && status.isReady) {
                AppLog.i("WifiAdb", "QS tile ready in ${elapsed}ms (bound=true, state=${status.state}, label='${status.secondaryLabel}')")
                return status
            }
            // Active Tiles after `am force-stop` may not hold a persistent ConnectionRecord until clicked,
            // while QSTileHost already reports clickable state=1/2 (non-UNAVAILABLE).
            if (!bound && status != null && status.isReady && elapsed >= 450L) {
                AppLog.i("WifiAdb", "QS tile ready in ${elapsed}ms (active-tile state=${status.state}, label='${status.secondaryLabel}')")
                return status
            }
            // Fallback for Android builds where QSTileHost dump format differs: bound + 350ms settle
            if (bound && status == null && elapsed >= 350L) {
                AppLog.i("WifiAdb", "QS tile service bound (QSTileHost status unavailable); proceeding")
                return null
            }
            delay(150)
        }
        AppLog.w("WifiAdb", "Timed out waiting for QS tile readiness after ${timeoutMs}ms (lastState=${lastStatus?.state})")
        return lastStatus
    }

    private suspend fun waitForPostClickConfirmation(
        comp: String,
        wantActive: Boolean,
        beforeSecondaryLabel: String,
        timeoutMs: Long
    ): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        val shortClass = comp.substringAfterLast('.')
        while (System.currentTimeMillis() < deadline) {
            delay(250)
            val out = execShell(
                "dumpsys vpn_management 2>/dev/null | head -n 8; " +
                    "echo '---QS---'; " +
                    "dumpsys activity service com.android.systemui/.SystemUIService QSTileHost 2>/dev/null | grep $shortClass"
            ) ?: continue
            val parts = out.split("---QS---", limit = 2)
            val vpnDump = parts.getOrNull(0).orEmpty()
            val tileDump = parts.getOrNull(1).orEmpty()

            val vpnActive = if (vpnDump.isNotBlank() && !vpnDump.contains("Can't find service")) {
                WildlifeConstants.parseWildlifeOwnerFromVpnManagement(vpnDump)
            } else {
                null
            }
            if (!wantActive && vpnActive == false) {
                return true
            }
            if (wantActive && vpnActive == true) {
                return true
            }
            val status = WildlifeConstants.parseQsTileStatus(tileDump)
            if (status != null) {
                if (!wantActive && status.state == 1 && !status.isActive && vpnActive != true) {
                    return true
                }
                if (wantActive) {
                    if (status.isActive) return true
                    // Tile entered connecting state (e.g. secondaryLabel changed to "正在连接…" / "Connecting…"),
                    // explicitly excluding "Disconnected" / "Paused" / "Off".
                    if (status.secondaryLabel != beforeSecondaryLabel &&
                        WildlifeConstants.isConnectingOrActiveSecondaryLabel(status.secondaryLabel)
                    ) {
                        return true
                    }
                }
            }
        }
        return false
    }

    private suspend fun resolveTileComponent(configured: String): String {
        if (configured.isNotBlank()) return configured.trim()
        discoveredTileComponent?.let { return it }
        val dump = execShell("dumpsys package ${WildlifeConstants.PACKAGE_NAME} | grep -m1 TileService")
        val parsed = dump?.let { WildlifeConstants.parseTileComponentFromDumpsys(it) }
            ?: WildlifeConstants.DEFAULT_TILE_COMPONENT
        discoveredTileComponent = parsed
        return parsed
    }

    fun disconnectQuietly() {
        connectedCached = false
        runCatching { manager.disconnect() }
    }

    companion object {
        @Volatile
        private var instance: NativeWifiAdbClient? = null

        @Suppress("DEPRECATION")
        fun queryWifiConnectedSync(context: Context): Boolean {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return false
            return runCatching {
                cm.allNetworks.any { net ->
                    val caps = cm.getNetworkCapabilities(net)
                    caps != null &&
                        caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                }
            }.getOrDefault(false)
        }

        fun getInstance(context: Context): NativeWifiAdbClient {
            return instance ?: synchronized(this) {
                instance ?: NativeWifiAdbClient(context.applicationContext).also { instance = it }
            }
        }
    }
}
