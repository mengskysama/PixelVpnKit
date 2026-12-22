package dev.pvk.pixelvpnkit.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import dev.pvk.pixelvpnkit.R
import dev.pvk.pixelvpnkit.control.NativeWifiAdbClient
import dev.pvk.pixelvpnkit.control.RecoveryExecutor
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.BatteryInfo
import dev.pvk.pixelvpnkit.data.EngineState
import dev.pvk.pixelvpnkit.data.RuntimeStateStore
import dev.pvk.pixelvpnkit.monitor.HealthHttpServer
import dev.pvk.pixelvpnkit.proxy.AndroidUnderlyingSocketBinder
import dev.pvk.pixelvpnkit.proxy.HandshakeSplitProxyServer
import dev.pvk.pixelvpnkit.proxy.HandshakeUpstreamConfig
import dev.pvk.pixelvpnkit.socks5.SessionRegistry
import dev.pvk.pixelvpnkit.socks5.Socks5Server
import dev.pvk.pixelvpnkit.socks5.Socks5ServerConfig
import dev.pvk.pixelvpnkit.ui.MainActivity
import dev.pvk.pixelvpnkit.vpn.DefaultTunnelProbe
import dev.pvk.pixelvpnkit.vpn.EngineCallbacks
import dev.pvk.pixelvpnkit.vpn.UnderlyingNetworkTracker
import dev.pvk.pixelvpnkit.vpn.VpnNetworkTracker
import dev.pvk.pixelvpnkit.vpn.VpnRecoveryEngine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.NetworkInterface

class KeepAliveService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile private var config: AppConfig = AppConfig()
    private var vpnTracker: VpnNetworkTracker? = null
    private var underlyingTracker: UnderlyingNetworkTracker? = null
    private var handshakeProxyServer: HandshakeSplitProxyServer? = null
    private val handshakeProxyLock = Any()
    private val proxyCoordinator get() = (application as dev.pvk.pixelvpnkit.App).proxyCoordinator
    @Volatile private var stopping = false
    private var stopJob: Job? = null
    private var latestStartId = 0
    private var sessionRegistry: SessionRegistry? = null
    private var recoveryEngine: VpnRecoveryEngine? = null
    private var socks5Server: Socks5Server? = null
    private var healthServer: HealthHttpServer? = null
    private var wifiAdbClient: NativeWifiAdbClient? = null

    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var metadataSyncJob: Job? = null
    private var wifiMonitorJob: Job? = null
    private var batteryReceiverRegistered = false
    @Volatile private var foregroundStarted = false

    private val batteryReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            intent ?: return
            val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
            val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100).coerceAtLeast(1)
            val pct = if (level >= 0) (level * 100) / scale else -1
            val tempTenths = intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0)
            val tempC = tempTenths / 10.0f
            val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN)
            val isPluggedIn = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) > 0

            RuntimeStateStore.update { it.copy(battery = BatteryInfo(pct, tempC, status, isPluggedIn)) }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
        wifiAdbClient = NativeWifiAdbClient.getInstance(applicationContext).also { it.startDiscovery() }
        registerBatteryMonitor()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        if (stopping) {
            if (intent?.action == ACTION_START || intent == null) {
                synchronized(handshakeProxyLock) { stopping = false }
                stopJob?.cancel()
                stopJob = null
            } else {
                return START_NOT_STICKY
            }
        }
        when (intent?.action) {
            ACTION_STOP -> {
                val alreadyStopping = synchronized(handshakeProxyLock) {
                    if (stopping) true else {
                        stopping = true
                        false
                    }
                }
                if (!alreadyStopping) {
                    stopJob = serviceScope.launch {
                        proxyCoordinator.release()
                        withContext(Dispatchers.Main.immediate) {
                            if (!stopping) return@withContext
                            stopAllComponents()
                            if (foregroundStarted) {
                                stopForeground(STOP_FOREGROUND_REMOVE)
                                foregroundStarted = false
                            }
                            stopSelf(latestStartId)
                        }
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_PROBE_NOW -> {
                val engine = recoveryEngine
                if (engine == null) {
                    if (!foregroundStarted) stopSelf()
                    return START_NOT_STICKY
                }
                engine.requestProbeNow()
                return START_STICKY
            }
            ACTION_FORCE_RECOVER, ACTION_RECONNECT_VPN -> {
                if (intent.action == ACTION_RECONNECT_VPN && AppConfig.load(applicationContext).keepaliveEnabled) {
                    AppLog.w("KeepAlive", "Ignored manual reconnect VPN: keepalive must be disabled first")
                    if (!foregroundStarted) stopSelf()
                    return if (foregroundStarted) START_STICKY else START_NOT_STICKY
                }
                val engine = recoveryEngine
                if (engine != null) {
                    engine.requestForceRecover()
                    return START_STICKY
                }
                serviceScope.launch {
                    try {
                        val exec = activeExecutor()
                        if (exec != null) {
                            exec.softReconnect(config.wildlifeTileComponent) ||
                                exec.forceRestartWildlife(config.wildlifeTileComponent)
                        }
                    } finally {
                        if (!foregroundStarted) stopSelf()
                    }
                }
                return START_NOT_STICKY
            }
            ACTION_DISCONNECT_VPN -> {
                val currentCfg = AppConfig.load(applicationContext)
                if (currentCfg.keepaliveEnabled) {
                    AppLog.w("KeepAlive", "Ignored manual disconnect VPN: keepalive must be disabled first")
                    if (!foregroundStarted) stopSelf()
                    return if (foregroundStarted) START_STICKY else START_NOT_STICKY
                }
                recoveryEngine?.onVpnLostImmediate("manual_disconnect_vpn")
                serviceScope.launch {
                    try {
                        val ok = activeExecutor()?.disconnectWildlife(config.wildlifeTileComponent) ?: false
                        AppLog.i("KeepAlive", "Manual disconnect VPN finished (ok=$ok)")
                    } finally {
                        if (!foregroundStarted) stopSelf()
                    }
                }
                return if (foregroundStarted) START_STICKY else START_NOT_STICKY
            }
            ACTION_SYNC_SETTINGS, ACTION_RELOAD_HANDSHAKE_PROXY -> {
                if (!foregroundStarted) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                val previous = config
                config = AppConfig.load(applicationContext)
                if (config.strictVpnBinding && !previous.strictVpnBinding) {
                    sessionRegistry?.killAll("strict_vpn_binding_enabled")
                }
                if (config.wakeLockEnabled != previous.wakeLockEnabled) acquirePowerAndWifiLocksIfEnabled()
                val state = recoveryEngine?.currentState ?: EngineState.STOPPED
                RuntimeStateStore.update {
                    it.copy(
                        keepaliveEnabled = config.keepaliveEnabled,
                        appLayerProbeEnabled = config.appLayerProbeEnabled,
                        strictVpnBinding = config.strictVpnBinding,
                        socksServing = computeSocksServing(state),
                        activeBindMode = computeActiveBindMode(state)
                    )
                }
                if (intent.action == ACTION_RELOAD_HANDSHAKE_PROXY) {
                    serviceScope.launch { syncHandshakeProxy() }
                }
                recoveryEngine?.notifyConfigChanged()
                updateNotification()
                return START_STICKY
            }
            ACTION_RELOAD_CONFIG -> {
                stopAllComponents()
                startAllComponents()
                return START_STICKY
            }
            else -> {
                if (recoveryEngine == null) {
                    startAllComponents()
                } else if (intent?.action == ACTION_START || intent == null) {
                    startAsForeground(getString(R.string.notif_running))
                    serviceScope.launch { syncHandshakeProxy() }
                    updateNotification()
                }
                return START_STICKY
            }
        }
    }

    override fun onDestroy() {
        stopJob?.cancel()
        stopJob = null
        foregroundStarted = false
        synchronized(handshakeProxyLock) {
            if (!stopping) proxyCoordinator.requestRelease()
            stopping = true
        }
        stopAllComponents()
        unregisterBatteryMonitor()
        serviceScope.cancel()
        RuntimeStateStore.resetStopped()
        super.onDestroy()
    }

    private fun startAllComponents() {
        config = AppConfig.load(applicationContext)
        startAsForeground(getString(R.string.notif_starting))

        acquirePowerAndWifiLocksIfEnabled()

        val registry = SessionRegistry { tcp, udp ->
            RuntimeStateStore.update { it.copy(activeTcpSessions = tcp, activeUdpSessions = udp) }
        }
        sessionRegistry = registry

        val uTracker = UnderlyingNetworkTracker(applicationContext)
        underlyingTracker = uTracker
        uTracker.start()

        val tracker = VpnNetworkTracker(applicationContext) {
            recoveryEngine?.onVpnLostImmediate("connectivity_on_lost")
        }
        vpnTracker = tracker
        tracker.start()

        val engine = VpnRecoveryEngine(
            configProvider = { config },
            vpnFlow = tracker.currentVpn,
            sessionRegistry = registry,
            tunnelProbe = DefaultTunnelProbe(),
            executorsProvider = { buildActiveExecutors() },
            autoReconnectAllowedProvider = {
                wifiAdbClient?.isWifiAvailable() == true
            },
            callbacks = EngineCallbacks(
                onStateChanged = { state ->
                    val snap = vpnTracker?.currentVpn?.value
                    val clearExit = state != EngineState.SERVING
                    RuntimeStateStore.update {
                        it.copy(
                            engineState = state,
                            socksServing = computeSocksServing(state),
                            activeBindMode = computeActiveBindMode(state),
                            vpnPresent = snap != null,
                            vpnValidated = snap?.validated == true,
                            vpnInterface = snap?.interfaceName.orEmpty(),
                            vpnLocalIps = snap?.allLocalIpStrings().orEmpty(),
                            lastKeepaliveLatencyMs = if (clearExit) -1 else it.lastKeepaliveLatencyMs,
                            lastTcpConnectLatencyMs = if (clearExit) -1 else it.lastTcpConnectLatencyMs,
                            exitIp = if (clearExit) "" else it.exitIp,
                            exitLoc = if (clearExit) "" else it.exitLoc,
                            exitColo = if (clearExit) "" else it.exitColo
                        )
                    }
                    updateNotification()
                },
                onVerified = { handle, trace ->
                    RuntimeStateStore.update {
                        it.copy(
                            vpnPresent = true,
                            vpnValidated = handle.snapshot.validated,
                            vpnInterface = handle.snapshot.interfaceName,
                            vpnLocalIps = handle.snapshot.allLocalIpStrings(),
                            activeBindMode = if (config.strictVpnBinding) handle.binder.effectiveMode else "SYSTEM_DEFAULT",
                            lastKeepaliveLatencyMs = trace?.latencyMs ?: it.lastKeepaliveLatencyMs,
                            lastTcpConnectLatencyMs = trace?.tcpConnectLatencyMs ?: it.lastTcpConnectLatencyMs,
                            lastKeepaliveOkEpochMs = if (trace != null) System.currentTimeMillis() else it.lastKeepaliveOkEpochMs,
                            exitIp = trace?.ip ?: it.exitIp,
                            exitLoc = trace?.loc ?: it.exitLoc,
                            exitColo = trace?.colo ?: it.exitColo,
                            consecutiveFailures = 0,
                            lastError = if (it.socksListening) "" else it.lastError
                        )
                    }
                    updateNotification()
                },
                onExitTraceResult = { trace ->
                    RuntimeStateStore.update {
                        val isServing = it.engineState == EngineState.SERVING
                        it.copy(
                            lastKeepaliveLatencyMs = if (isServing && trace.ok) trace.latencyMs else if (!isServing) -1 else it.lastKeepaliveLatencyMs,
                            lastTcpConnectLatencyMs = if (isServing && trace.ok) trace.tcpConnectLatencyMs else if (!isServing) -1 else it.lastTcpConnectLatencyMs,
                            lastKeepaliveOkEpochMs = if (isServing && trace.ok) System.currentTimeMillis() else it.lastKeepaliveOkEpochMs,
                            exitIp = if (isServing && trace.ok) trace.ip else if (!isServing) "" else it.exitIp,
                            exitLoc = if (isServing && trace.ok) trace.loc else if (!isServing) "" else it.exitLoc,
                            exitColo = if (isServing && trace.ok) trace.colo else if (!isServing) "" else it.exitColo,
                            lastError = if (!it.socksListening) it.lastError else if (trace.ok) "" else trace.error
                        )
                    }
                    if (trace.ok) {
                        updateNotification()
                    }
                },
                onRecoveryTriggered = { recCount, consecFails, _ ->
                    RuntimeStateStore.update {
                        it.copy(recoveryCount = recCount, consecutiveFailures = consecFails)
                    }
                    updateNotification()
                },
                onError = { err ->
                    RuntimeStateStore.update { it.copy(lastError = err) }
                }
            )
        )
        recoveryEngine = engine

        val s5Config = Socks5ServerConfig(
            listenHost = config.listenHost,
            listenPort = config.socksPort,
            authEnabled = config.authEnabled,
            username = config.username,
            password = config.password,
            udpIdleTimeoutMs = config.udpIdleTimeoutSec * 1000L
        )
        val s5 = Socks5Server(
            config = s5Config,
            vpnGate = engine,
            sessionRegistry = registry,
            scope = serviceScope,
            onStatsChanged = { handled, rejected ->
                RuntimeStateStore.update {
                    it.copy(totalConnectionsHandled = handled, totalRejectedByGate = rejected)
                }
            }
        )
        try {
            s5.start()
            socks5Server = s5
        } catch (e: Exception) {
            AppLog.e("KeepAlive", "Failed to start SOCKS5 server on :${config.socksPort}", e)
            RuntimeStateStore.update { it.copy(lastError = "SOCKS5 bind failed: ${e.message}") }
        }

        if (config.healthEnabled) {
            val hs = HealthHttpServer(
                listenHost = config.listenHost,
                port = config.healthPort,
                snapshotProvider = {
                    RuntimeStateStore.state.value.copy(
                        socksListening = s5.isRunning,
                        socksServing = s5.isRunning && engine.currentRoute() != null
                    )
                },
                scope = serviceScope
            )
            hs.start()
            healthServer = hs
        }

        val lanIp = detectLanIpv4()
        RuntimeStateStore.update {
            it.copy(
                serviceRunning = true,
                keepaliveEnabled = config.keepaliveEnabled,
                appLayerProbeEnabled = config.appLayerProbeEnabled,
                strictVpnBinding = config.strictVpnBinding,
                handshakeProxyActive = false,
                handshakeProxyActiveRouted = 0,
                handshakeProxyActiveDirect = 0,
                socksListening = socks5Server?.isRunning == true,
                socksServing = computeSocksServing(EngineState.BOOT),
                activeBindMode = computeActiveBindMode(EngineState.BOOT),
                lanIp = lanIp,
                socksPort = config.socksPort,
                startedAtEpochMs = System.currentTimeMillis()
            )
        }

        serviceScope.launch { syncHandshakeProxy() }

        engine.start(serviceScope)

        // Immediately wake FSM & refresh status when Wi-Fi disconnects/reconnects
        wifiMonitorJob?.cancel()
        wifiAdbClient?.let { adb ->
            wifiMonitorJob = serviceScope.launch {
                var first = true
                adb.wifiConnected.collect {
                    if (first) {
                        first = false
                        return@collect
                    }
                    RuntimeStateStore.update { it.copy(wifiAdbStatus = adb.statusSummary()) }
                    recoveryEngine?.notifyConfigChanged()
                }
            }
        }

        // Periodic UI/status metadata sync (LAN IP, VPN snapshot, Wireless ADB status)
        metadataSyncJob?.cancel()
        metadataSyncJob = serviceScope.launch {
            while (isActive) {
                val snap = vpnTracker?.currentVpn?.value
                val wifiAdbText = wifiAdbClient?.statusSummary() ?: "N/A"
                val curLanIp = detectLanIpv4()
                RuntimeStateStore.update {
                    it.copy(
                        vpnPresent = snap != null,
                        vpnValidated = snap?.validated == true,
                        vpnInterface = snap?.interfaceName.orEmpty(),
                        vpnLocalIps = snap?.allLocalIpStrings().orEmpty(),
                        wifiAdbStatus = wifiAdbText,
                        lanIp = curLanIp.ifEmpty { it.lanIp }
                    )
                }
                delay(5_000L)
            }
        }
    }

    private fun stopAllComponents() {
        wifiMonitorJob?.cancel()
        wifiMonitorJob = null
        metadataSyncJob?.cancel()
        metadataSyncJob = null
        healthServer?.stop()
        healthServer = null
        socks5Server?.stop()
        socks5Server = null
        synchronized(handshakeProxyLock) {
            proxyCoordinator.setListenerAvailable(false)
            handshakeProxyServer?.stop()
            handshakeProxyServer = null
        }
        recoveryEngine?.stop()
        recoveryEngine = null
        vpnTracker?.stop()
        vpnTracker = null
        underlyingTracker?.stop()
        underlyingTracker = null
        sessionRegistry?.killAll("service_stop")
        sessionRegistry = null
        releasePowerAndWifiLocks()
        RuntimeStateStore.resetStopped()
    }

    private fun currentHandshakeUpstreamConfig(config: AppConfig = this.config) = HandshakeUpstreamConfig(
        type = config.handshakeUpstreamType,
        host = config.handshakeUpstreamHost.trim(),
        port = config.handshakeUpstreamPort,
        username = config.handshakeUpstreamUser,
        password = config.handshakeUpstreamPass,
        wsPath = config.handshakeWsPath,
        builtinRegion = config.handshakeBuiltinRegion
    )

    private fun syncHandshakeProxy() = synchronized(handshakeProxyLock) {
        if (stopping || recoveryEngine == null) return@synchronized
        val upstreamCfg = currentHandshakeUpstreamConfig()
        if (!upstreamCfg.isValid()) {
            stopHandshakeProxy("Invalid upstream host or port")
            return@synchronized
        }

        val desiredPort = config.handshakeLocalPort
        if (handshakeProxyServer?.isRunning != true || handshakeProxyServer?.boundPort != desiredPort) {
            handshakeProxyServer?.stop()
            val binder = AndroidUnderlyingSocketBinder {
                underlyingTracker?.currentNetwork?.value
                    ?: UnderlyingNetworkTracker.findCurrentPhysicalNetwork(applicationContext)
            }
            val srv = HandshakeSplitProxyServer(
                listenPort = desiredPort,
                upstreamConfigProvider = { currentHandshakeUpstreamConfig() },
                underlyingBinder = binder,
                onStatsChanged = { activeRouted, activeDirect, totalRouted, totalDirect ->
                    RuntimeStateStore.update {
                        it.copy(
                            handshakeProxyActiveRouted = activeRouted,
                            handshakeProxyActiveDirect = activeDirect,
                            handshakeProxyRoutedCount = totalRouted,
                            handshakeProxyDirectCount = totalDirect
                        )
                    }
                }
            )
            try {
                srv.start()
                handshakeProxyServer = srv
            } catch (e: Exception) {
                val msg = "Handshake proxy bind failed on 127.0.0.1:$desiredPort: ${e.message}"
                stopHandshakeProxy(msg)
                return@synchronized
            }
        }

        proxyCoordinator.setListenerAvailable(true)
        RuntimeStateStore.update { it.copy(handshakeProxyActive = true) }
    }

    private fun stopHandshakeProxy(error: String) {
        AppLog.w("HandshakeProxy", error)
        proxyCoordinator.requestRelease()
        synchronized(handshakeProxyLock) {
            handshakeProxyServer?.stop()
            handshakeProxyServer = null
        }
        RuntimeStateStore.update {
            it.copy(
                handshakeProxyActive = false,
                handshakeProxyActiveRouted = 0,
                handshakeProxyActiveDirect = 0,
                lastError = error
            )
        }
    }

    private fun computeSocksServing(state: EngineState): Boolean {
        if (state == EngineState.STOPPED) return false
        return socks5Server?.isRunning == true && recoveryEngine?.currentRoute() != null
    }

    private fun computeActiveBindMode(state: EngineState): String {
        if (state == EngineState.STOPPED) return "NONE"
        if (!config.strictVpnBinding) return "SYSTEM_DEFAULT"
        return if (state == EngineState.SERVING) {
            recoveryEngine?.currentBinder()?.effectiveMode ?: "BIND_NETWORK"
        } else {
            "GATE_CLOSED"
        }
    }

    private fun activeExecutor(): RecoveryExecutor? =
        wifiAdbClient?.also { it.startDiscovery() }

    private fun buildActiveExecutors(): List<RecoveryExecutor> {
        return listOfNotNull(activeExecutor())
    }

    private fun acquirePowerAndWifiLocksIfEnabled() {
        releasePowerAndWifiLocks()
        if (!config.wakeLockEnabled) return
        runCatching {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "PixelVpnKit::KeepAlive").apply {
                setReferenceCounted(false)
                acquire()
            }
        }
        runCatching {
            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            val mode = WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            wifiLock = wm.createWifiLock(mode, "PixelVpnKit::WifiLock").apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releasePowerAndWifiLocks() {
        runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        wakeLock = null
        runCatching { if (wifiLock?.isHeld == true) wifiLock?.release() }
        wifiLock = null
    }

    private fun registerBatteryMonitor() {
        if (batteryReceiverRegistered) return
        val filter = IntentFilter(Intent.ACTION_BATTERY_CHANGED)
        ContextCompat.registerReceiver(this, batteryReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        batteryReceiverRegistered = true
    }

    private fun unregisterBatteryMonitor() {
        if (!batteryReceiverRegistered) return
        runCatching { unregisterReceiver(batteryReceiver) }
        batteryReceiverRegistered = false
    }

    private fun createNotificationChannel() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notif_service_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.notif_service_channel_desc)
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun startAsForeground(text: String) {
        val notification = buildNotification(text)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        foregroundStarted = true
    }

    private fun updateNotification() {
        val s = RuntimeStateStore.state.value
        val text = buildString {
            append(s.engineState.name)
            if (!s.strictVpnBinding) append(" | ${getString(R.string.notif_non_strict)}")
            if (s.engineState == EngineState.SERVING && s.exitIp.isNotEmpty()) append(" | ${s.exitIp} (${s.exitLoc})")
            append(" | TCP:${s.activeTcpSessions} UDP:${s.activeUdpSessions}")
            if (s.battery.temperatureC > 0f) append(" | ${s.battery.temperatureC}°C")
        }
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIFICATION_ID, buildNotification(text))
    }

    private fun buildNotification(contentText: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openIntent)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "pvk_keepalive_channel"
        private const val NOTIFICATION_ID = 1001

        const val ACTION_START = "dev.pvk.pixelvpnkit.ACTION_START"
        const val ACTION_STOP = "dev.pvk.pixelvpnkit.ACTION_STOP"
        const val ACTION_PROBE_NOW = "dev.pvk.pixelvpnkit.ACTION_PROBE_NOW"
        const val ACTION_FORCE_RECOVER = "dev.pvk.pixelvpnkit.ACTION_FORCE_RECOVER"
        const val ACTION_RECONNECT_VPN = "dev.pvk.pixelvpnkit.ACTION_RECONNECT_VPN"
        const val ACTION_DISCONNECT_VPN = "dev.pvk.pixelvpnkit.ACTION_DISCONNECT_VPN"
        const val ACTION_SYNC_SETTINGS = "dev.pvk.pixelvpnkit.ACTION_SYNC_SETTINGS"
        const val ACTION_RELOAD_HANDSHAKE_PROXY = "dev.pvk.pixelvpnkit.ACTION_RELOAD_HANDSHAKE_PROXY"
        const val ACTION_RELOAD_CONFIG = "dev.pvk.pixelvpnkit.ACTION_RELOAD_CONFIG"

        fun reloadHandshakeProxy(context: Context) {
            if (!RuntimeStateStore.state.value.serviceRunning) return
            val intent = Intent(context, KeepAliveService::class.java)
                .setAction(ACTION_RELOAD_HANDSHAKE_PROXY)
            runCatching { context.startService(intent) }
        }

        fun startService(context: Context) {
            val intent = Intent(context, KeepAliveService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, intent)
        }

        fun sendAction(context: Context, action: String) {
            if (action == ACTION_START) {
                startService(context)
                return
            }
            if (!RuntimeStateStore.state.value.serviceRunning) return
            val intent = Intent(context, KeepAliveService::class.java).setAction(action)
            runCatching { context.startService(intent) }
        }

        fun detectLanIpv4(): String {
            return runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return ""
                var ethIp = ""
                var wlanIp = ""
                var fallback = ""
                while (ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    if (!nif.isUp || nif.isLoopback) continue
                    val name = nif.name.lowercase()
                    if (name.startsWith("tun") || name.startsWith("ipsec") || name.startsWith("rmnet")) continue
                    val addrs = nif.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val addr = addrs.nextElement()
                        if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                            val ip = addr.hostAddress.orEmpty()
                            when {
                                name.startsWith("eth") && ethIp.isEmpty() -> ethIp = ip
                                name.startsWith("wlan") && wlanIp.isEmpty() -> wlanIp = ip
                                fallback.isEmpty() -> fallback = ip
                            }
                        }
                    }
                }
                when {
                    ethIp.isNotEmpty() -> ethIp
                    wlanIp.isNotEmpty() -> wlanIp
                    else -> fallback
                }
            }.getOrDefault("")
        }
    }
}
