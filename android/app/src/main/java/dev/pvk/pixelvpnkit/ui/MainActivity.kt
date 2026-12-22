package dev.pvk.pixelvpnkit.ui

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import dev.pvk.pixelvpnkit.R
import dev.pvk.pixelvpnkit.control.NativeWifiAdbClient
import dev.pvk.pixelvpnkit.control.PairingReplyReceiver
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.BatteryPowerState
import dev.pvk.pixelvpnkit.data.EngineState
import dev.pvk.pixelvpnkit.data.RuntimeSnapshot
import dev.pvk.pixelvpnkit.data.RuntimeStateStore
import dev.pvk.pixelvpnkit.databinding.ActivityMainBinding
import dev.pvk.pixelvpnkit.service.KeepAliveService
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var upstreamPanel: UpstreamPanel
    private lateinit var wifiAdbClient: NativeWifiAdbClient
    private var suppressKeepaliveListener = false
    private var manualVpnActionBusy = false
    private var testWifiAdbBusy = false
    private var lastRenderedAdbStatus: String = ""

    private val notifPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { /* best effort */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)
        applySystemBarInsets()
        binding.btnProjectHomepage.setOnClickListener {
            val url = Uri.parse(getString(R.string.project_homepage_url))
            try {
                startActivity(Intent(Intent.ACTION_VIEW, url))
            } catch (_: ActivityNotFoundException) {
                Toast.makeText(this, R.string.err_project_homepage_unavailable, Toast.LENGTH_SHORT).show()
            }
        }

        wifiAdbClient = NativeWifiAdbClient.getInstance(applicationContext).also {
            it.startDiscovery()
        }

        val cfg = AppConfig.load(this)
        loadConfigIntoUi(cfg)
        RuntimeStateStore.update {
            it.copy(
                keepaliveEnabled = cfg.keepaliveEnabled,
                appLayerProbeEnabled = cfg.appLayerProbeEnabled,
                strictVpnBinding = cfg.strictVpnBinding,
            )
        }
        setupButtons()
        updateWifiAdbPanel()
        requestNotificationPermissionIfNeeded()
        observeFlows()
        handleLaunchIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        (application as dev.pvk.pixelvpnkit.App).proxyCoordinator.refresh()
        updateWifiAdbPanel()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleLaunchIntent(intent)
    }

    private fun applySystemBarInsets() {
        val baseLeft = binding.contentContainer.paddingLeft
        val baseTop = binding.contentContainer.paddingTop
        val baseRight = binding.contentContainer.paddingRight
        val baseBottom = binding.contentContainer.paddingBottom
        ViewCompat.setOnApplyWindowInsetsListener(binding.rootScrollView) { _, insets ->
            val bars = insets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            binding.contentContainer.setPadding(
                baseLeft + bars.left,
                baseTop + bars.top,
                baseRight + bars.right,
                baseBottom + bars.bottom
            )
            insets
        }
        ViewCompat.requestApplyInsets(binding.rootScrollView)
    }

    private fun handleLaunchIntent(launchIntent: Intent?) {
        if (launchIntent?.getBooleanExtra("auto_start", false) == true) {
            if (!RuntimeStateStore.state.value.serviceRunning) {
                KeepAliveService.startService(this)
            }
        }
    }

    private fun loadConfigIntoUi(cfg: AppConfig) {
        binding.etSocksPort.setText(cfg.socksPort.toString())
        binding.etUsername.setText(cfg.username)
        binding.etPassword.setText(cfg.password)
        binding.swStrictVpnBinding.isChecked = cfg.strictVpnBinding
        suppressKeepaliveListener = true
        binding.swKeepaliveEnabled.isChecked = cfg.keepaliveEnabled
        suppressKeepaliveListener = false
        binding.swAppLayerProbe.text = getString(R.string.switch_app_layer_probe)
        binding.swAppLayerProbe.isChecked = cfg.appLayerProbeEnabled
        binding.swAuthEnabled.isChecked = cfg.authEnabled
        binding.layoutAuthFields.visibility = if (cfg.authEnabled) View.VISIBLE else View.GONE
        binding.swWakeLock.isChecked = cfg.wakeLockEnabled

        updateKeepaliveCard(cfg.keepaliveEnabled)
        upstreamPanel = UpstreamPanel(this, binding, wifiAdbClient, ::isWifiAdbReady)
        upstreamPanel.bind(cfg)
    }

    private fun isWifiAdbReady(): Boolean =
        wifiAdbClient.isWifiAvailable() &&
            (wifiAdbClient.isConnected() || wifiAdbClient.isPaired())

    private fun readSocksConfig(): AppConfig? {
        val current = AppConfig.load(this)
        val port = binding.etSocksPort.text.toString().toIntOrNull()
        val username = binding.etUsername.text.toString().trim()
        val password = binding.etPassword.text.toString()
        val auth = binding.swAuthEnabled.isChecked
        if (port == null || port !in 1024..65535 || port == current.healthPort ||
            port == current.handshakeLocalPort || (auth && listOf(username, password).any {
                it.toByteArray().size !in 1..255
            })
        ) {
            Toast.makeText(this, R.string.invalid_socks_config, Toast.LENGTH_LONG).show()
            return null
        }
        return current.copy(socksPort = port, username = username, password = password, authEnabled = auth)
    }

    private fun saveSwitch(config: AppConfig, message: Int) {
        AppConfig.save(this, config)
        if (RuntimeStateStore.state.value.serviceRunning) {
            KeepAliveService.sendAction(this, KeepAliveService.ACTION_SYNC_SETTINGS)
        } else {
            RuntimeStateStore.update {
                it.copy(
                    keepaliveEnabled = config.keepaliveEnabled,
                    appLayerProbeEnabled = config.appLayerProbeEnabled,
                    strictVpnBinding = config.strictVpnBinding
                )
            }
        }
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }

    @SuppressLint("BatteryLife")
    private fun setupButtons() {
        binding.swStrictVpnBinding.setOnCheckedChangeListener { _, isChecked ->
            val current = AppConfig.load(this)
            if (current.strictVpnBinding != isChecked) {
                saveSwitch(
                    current.copy(strictVpnBinding = isChecked),
                    if (isChecked) R.string.toast_strict_vpn_on else R.string.toast_strict_vpn_off
                )
            }
        }

        binding.swKeepaliveEnabled.setOnCheckedChangeListener { _, isChecked ->
            if (suppressKeepaliveListener) return@setOnCheckedChangeListener
            val current = AppConfig.load(this)
            if (current.keepaliveEnabled != isChecked) {
                saveSwitch(
                    current.copy(keepaliveEnabled = isChecked),
                    if (isChecked) R.string.toast_keepalive_enabled else R.string.toast_keepalive_disabled
                )
                updateKeepaliveCard(isChecked)
            }
        }

        binding.swAppLayerProbe.setOnCheckedChangeListener { _, isChecked ->
            val current = AppConfig.load(this)
            if (current.appLayerProbeEnabled != isChecked) {
                saveSwitch(
                    current.copy(appLayerProbeEnabled = isChecked),
                    if (isChecked) R.string.toast_app_probe_on else R.string.toast_app_probe_off
                )
            }
        }

        binding.swAuthEnabled.setOnCheckedChangeListener { _, isChecked ->
            binding.layoutAuthFields.visibility = if (isChecked) View.VISIBLE else View.GONE
        }

        binding.swWakeLock.setOnCheckedChangeListener { _, isChecked ->
            val current = AppConfig.load(this)
            if (current.wakeLockEnabled != isChecked) {
                saveSwitch(
                    current.copy(wakeLockEnabled = isChecked),
                    if (isChecked) R.string.toast_wakelock_on else R.string.toast_wakelock_off
                )
            }
        }

        binding.btnToggleService.setOnClickListener {
            val running = RuntimeStateStore.state.value.serviceRunning
            if (running) {
                KeepAliveService.sendAction(this, KeepAliveService.ACTION_STOP)
            } else {
                AppConfig.save(this, readSocksConfig() ?: return@setOnClickListener)
                KeepAliveService.startService(this)
            }
        }

        binding.btnProbeNow.setOnClickListener {
            if (!RuntimeStateStore.state.value.serviceRunning) {
                Toast.makeText(this, R.string.toast_start_service_first, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            KeepAliveService.sendAction(this, KeepAliveService.ACTION_PROBE_NOW)
            Toast.makeText(this, R.string.toast_probe_triggered, Toast.LENGTH_SHORT).show()
        }

        // === Wireless ADB ===
        binding.btnNotifyPair.setOnClickListener {
            if (!wifiAdbClient.isWifiAvailable()) {
                Toast.makeText(this, R.string.err_wifi_required_for_adb, Toast.LENGTH_SHORT).show()
                updateWifiAdbPanel()
                return@setOnClickListener
            }
            wifiAdbClient.startPairingDiscovery()
            wifiAdbClient.startDiscovery()
            PairingReplyReceiver.postPairingNotification(this)
            Toast.makeText(
                this,
                R.string.toast_pair_notif_posted,
                Toast.LENGTH_LONG
            ).show()
            runCatching {
                startActivity(Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS))
            }.onFailure {
                startActivity(Intent(Settings.ACTION_SETTINGS))
            }
        }

        binding.btnTestWifiAdb.setOnClickListener {
            if (!wifiAdbClient.isWifiAvailable()) {
                Toast.makeText(this, R.string.err_wifi_required_for_adb, Toast.LENGTH_SHORT).show()
                updateWifiAdbPanel()
                return@setOnClickListener
            }
            testWifiAdbBusy = true
            updateWifiAdbPanel()
            lifecycleScope.launch {
                val res = try {
                    wifiAdbClient.testShellConnection()
                } finally {
                    testWifiAdbBusy = false
                    updateWifiAdbPanel()
                }
                val toastMsg = if (res.ok) {
                    getString(R.string.toast_wifi_adb_ok)
                } else {
                    getString(R.string.toast_wifi_adb_fail, res.message)
                }
                Toast.makeText(this@MainActivity, toastMsg, Toast.LENGTH_LONG).show()
            }
        }

        // === VPN Keepalive ===
        binding.btnDisconnectVpn.setOnClickListener {
            val cfg = AppConfig.load(this)
            if (cfg.keepaliveEnabled) {
                Toast.makeText(this, R.string.toast_disable_keepalive_before_disconnect, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (!wifiAdbClient.isWifiAvailable()) {
                Toast.makeText(this, R.string.err_wifi_required_for_adb, Toast.LENGTH_SHORT).show()
                updateKeepaliveCard(cfg.keepaliveEnabled)
                return@setOnClickListener
            }
            if (RuntimeStateStore.state.value.serviceRunning) {
                KeepAliveService.sendAction(this, KeepAliveService.ACTION_DISCONNECT_VPN)
                Toast.makeText(this, R.string.toast_disconnecting_vpn, Toast.LENGTH_SHORT).show()
            } else {
                manualVpnActionBusy = true
                updateKeepaliveCard(cfg.keepaliveEnabled)
                lifecycleScope.launch {
                    val ok = wifiAdbClient.disconnectWildlife(cfg.wildlifeTileComponent)
                    manualVpnActionBusy = false
                    val latest = AppConfig.load(this@MainActivity)
                    updateKeepaliveCard(latest.keepaliveEnabled)
                    updateWifiAdbPanel()
                    Toast.makeText(
                        this@MainActivity,
                        if (ok) R.string.toast_disconnected_vpn else R.string.toast_disconnect_failed,
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }

        binding.btnReconnectVpn.setOnClickListener {
            val cfg = AppConfig.load(this)
            if (cfg.keepaliveEnabled) {
                Toast.makeText(this, R.string.toast_disable_keepalive_before_reconnect, Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (!wifiAdbClient.isWifiAvailable()) {
                Toast.makeText(this, R.string.err_wifi_required_for_adb, Toast.LENGTH_SHORT).show()
                updateKeepaliveCard(cfg.keepaliveEnabled)
                return@setOnClickListener
            }
            if (RuntimeStateStore.state.value.serviceRunning) {
                KeepAliveService.sendAction(this, KeepAliveService.ACTION_RECONNECT_VPN)
                Toast.makeText(this, R.string.toast_reconnecting_vpn, Toast.LENGTH_SHORT).show()
            } else {
                manualVpnActionBusy = true
                updateKeepaliveCard(cfg.keepaliveEnabled)
                lifecycleScope.launch {
                    val ok = wifiAdbClient.softReconnect(cfg.wildlifeTileComponent) ||
                        wifiAdbClient.forceRestartWildlife(cfg.wildlifeTileComponent)
                    manualVpnActionBusy = false
                    val latest = AppConfig.load(this@MainActivity)
                    updateKeepaliveCard(latest.keepaliveEnabled)
                    updateWifiAdbPanel()
                    Toast.makeText(
                        this@MainActivity,
                        if (ok) R.string.toast_reconnected_vpn else R.string.toast_reconnect_failed,
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }

        // === Advanced & SOCKS5 ===
        binding.btnSaveConfig.setOnClickListener {
            saveAndApplyUiConfig()
        }

        binding.btnBatteryOpt.setOnClickListener {
            runCatching {
                startActivity(
                    Intent(
                        Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                        Uri.parse("package:$packageName")
                    )
                )
            }.onFailure {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        }

        binding.btnClearLogs.setOnClickListener {
            AppLog.clear()
        }
    }

    private fun saveAndApplyUiConfig() {
        val newCfg = readSocksConfig() ?: return
        AppConfig.save(this, newCfg)
        if (RuntimeStateStore.state.value.serviceRunning) {
            KeepAliveService.sendAction(this, KeepAliveService.ACTION_RELOAD_CONFIG)
        }
        updateKeepaliveCard(newCfg.keepaliveEnabled)
        Toast.makeText(this, R.string.toast_config_saved, Toast.LENGTH_SHORT).show()
    }

    private fun observeFlows() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                launch {
                    RuntimeStateStore.state.collect {
                        renderSnapshot(it)
                        updateWifiAdbPanel()
                    }
                }
                launch {
                    wifiAdbClient.mdns.connectEndpoint.collect {
                        updateWifiAdbPanel()
                    }
                }
                launch {
                    wifiAdbClient.wifiConnected.collect {
                        updateWifiAdbPanel()
                        renderSnapshot(RuntimeStateStore.state.value)
                    }
                }
                launch {
                    AppLog.lines.collect { lines ->
                        binding.tvLogs.text = if (lines.isEmpty()) {
                            getString(R.string.logs_empty)
                        } else {
                            lines.takeLast(60).reversed().joinToString("\n")
                        }
                    }
                }
            }
        }
    }

    private fun updateWifiAdbPanel() {
        val onWifi = wifiAdbClient.isWifiAvailable()
        binding.tvWifiAdbOfflineWarning.visibility = if (!onWifi) View.VISIBLE else View.GONE
        binding.tvWorkModeHint.text = getString(R.string.hint_wifi_adb)

        val connected = wifiAdbClient.isConnected()
        val paired = connected || wifiAdbClient.isPaired()
        binding.btnNotifyPair.apply {
            setText(
                when {
                    connected -> R.string.btn_paired
                    paired -> R.string.btn_repair
                    else -> R.string.btn_pair
                }
            )
            val canPair = onWifi && !connected
            isEnabled = canPair
            isClickable = canPair
        }
        binding.btnTestWifiAdb.isEnabled = onWifi && !testWifiAdbBusy
        updateKeepaliveCard(RuntimeStateStore.state.value.keepaliveEnabled)
        upstreamPanel.refresh()
    }

    private fun updateKeepaliveCard(enabled: Boolean) {
        if (binding.swKeepaliveEnabled.isChecked != enabled) {
            suppressKeepaliveListener = true
            binding.swKeepaliveEnabled.isChecked = enabled
            suppressKeepaliveListener = false
        }
        val adbBlockedOffWifi = !wifiAdbClient.isWifiAvailable()
        binding.swKeepaliveEnabled.isEnabled = !adbBlockedOffWifi
        binding.tvKeepaliveWifiHint.visibility = if (adbBlockedOffWifi) View.VISIBLE else View.GONE
        binding.btnDisconnectVpn.isEnabled = !enabled && !manualVpnActionBusy && !adbBlockedOffWifi
        binding.btnReconnectVpn.isEnabled = !enabled && !manualVpnActionBusy && !adbBlockedOffWifi
    }

    private fun renderSnapshot(s: RuntimeSnapshot) {
        val stateColorRes = when (s.engineState) {
            EngineState.SERVING -> R.color.pvk_ok
            EngineState.DEGRADED, EngineState.RECOVERING, EngineState.COOLDOWN -> R.color.pvk_err
            else -> R.color.pvk_warn
        }
        binding.tvStateHeader.text = getString(R.string.state_header, s.engineState.name)
        binding.tvStateHeader.setTextColor(ContextCompat.getColor(this, stateColorRes))
        binding.btnToggleService.text = getString(
            if (s.serviceRunning) R.string.btn_stop_service else R.string.btn_start_service
        )
        binding.btnProbeNow.isEnabled = s.serviceRunning
        updateKeepaliveCard(s.keepaliveEnabled)
        if (s.wifiAdbStatus != lastRenderedAdbStatus) {
            lastRenderedAdbStatus = s.wifiAdbStatus
            updateWifiAdbPanel()
        }

        val lanEndpoint = if (s.lanIp.isNotEmpty()) "${s.lanIp}:${s.socksPort}" else "0.0.0.0:${s.socksPort}"
        val adbStatus = if (!wifiAdbClient.isWifiAvailable()) {
            getString(R.string.wifi_adb_not_on_wifi)
        } else {
            s.wifiAdbStatus
        }
        val details = buildString {
            if (s.serviceRunning && !s.socksListening) {
                appendLine(getString(R.string.socks_not_listening, s.socksPort))
            } else {
                appendLine(getString(R.string.status_line_socks5, lanEndpoint))
            }
            appendLine(getString(R.string.status_line_sessions, s.activeTcpSessions, s.activeUdpSessions, s.totalConnectionsHandled, s.totalRejectedByGate))
            appendLine(getString(R.string.status_line_vpn, s.vpnInterface.ifEmpty { "-" }, s.vpnLocalIps.joinToString(",")))
            if (s.engineState == EngineState.SERVING && s.exitIp.isNotEmpty()) {
                append(getString(R.string.status_line_exit, s.exitIp, s.exitLoc.ifEmpty { "-" }, s.exitColo.ifEmpty { "-" }))
                if (s.lastTcpConnectLatencyMs >= 0) {
                    append(' ')
                    append(getString(R.string.status_tcp_latency, s.lastTcpConnectLatencyMs))
                }
                appendLine()
            }
            appendLine(getString(R.string.status_line_mode, adbStatus, s.recoveryCount))
            appendLine(
                getString(
                    R.string.status_line_handshake,
                    s.handshakeProxyRoutedCount,
                    s.handshakeProxyActiveRouted + s.handshakeProxyActiveDirect
                )
            )
            val batteryState = when (s.battery.powerState) {
                BatteryPowerState.POWER_CONNECTED -> R.string.battery_power_connected
                BatteryPowerState.CHARGING -> R.string.battery_charging
                BatteryPowerState.NOT_CHARGING -> R.string.battery_not_charging
            }
            appendLine(getString(R.string.status_line_battery, s.battery.levelPct, s.battery.temperatureC, getString(batteryState)))
            if (s.proxyCleanupPending) appendLine(getString(R.string.proxy_restore_pending))
            if (s.lastError.isNotEmpty()) {
                appendLine(getString(R.string.status_line_error, s.lastError))
            }
        }
        binding.tvStatusDetails.text = details.trimEnd()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
