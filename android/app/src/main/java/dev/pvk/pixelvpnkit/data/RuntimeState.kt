package dev.pvk.pixelvpnkit.data

import android.os.BatteryManager
import dev.pvk.pixelvpnkit.control.ProxyStatus
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class EngineState {
    STOPPED,
    BOOT,
    WAIT_VPN,
    VERIFYING,
    SERVING,
    DEGRADED,
    RECOVERING,
    WAIT_RECONNECT,
    COOLDOWN
}

enum class BatteryPowerState { POWER_CONNECTED, CHARGING, NOT_CHARGING }

data class BatteryInfo(
    val levelPct: Int = -1,
    val temperatureC: Float = 0f,
    val status: Int = BatteryManager.BATTERY_STATUS_UNKNOWN,
    val isPluggedIn: Boolean = false
) {
    val powerState: BatteryPowerState
        get() = when {
            status == BatteryManager.BATTERY_STATUS_CHARGING -> BatteryPowerState.CHARGING
            isPluggedIn -> BatteryPowerState.POWER_CONNECTED
            else -> BatteryPowerState.NOT_CHARGING
        }

    // Keep the health endpoint's existing charging flag for a full battery.
    val isCharging: Boolean
        get() = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
}

data class RuntimeSnapshot(
    val serviceRunning: Boolean = false,
    val keepaliveEnabled: Boolean = false,
    val appLayerProbeEnabled: Boolean = true,
    val strictVpnBinding: Boolean = true,
    val handshakeProxyActive: Boolean = false,
    val proxyStatus: ProxyStatus = ProxyStatus.UNKNOWN,
    val proxyChangeInProgress: Boolean = false,
    val proxyCleanupPending: Boolean = false,
    val handshakeProxyActiveRouted: Int = 0,
    val handshakeProxyActiveDirect: Int = 0,
    val handshakeProxyRoutedCount: Long = 0,
    val handshakeProxyDirectCount: Long = 0,
    val engineState: EngineState = EngineState.STOPPED,
    val vpnPresent: Boolean = false,
    val vpnValidated: Boolean = false,
    val vpnInterface: String = "",
    val vpnLocalIps: List<String> = emptyList(),
    val activeBindMode: String = "NONE",
    val socksListening: Boolean = false,
    val socksServing: Boolean = false,
    val lanIp: String = "",
    val socksPort: Int = 10808,
    val activeTcpSessions: Int = 0,
    val activeUdpSessions: Int = 0,
    val totalConnectionsHandled: Long = 0,
    val totalRejectedByGate: Long = 0,
    val lastKeepaliveLatencyMs: Long = -1,
    val lastTcpConnectLatencyMs: Long = -1,
    val lastKeepaliveOkEpochMs: Long = 0,
    val exitIp: String = "",
    val exitLoc: String = "",
    val exitColo: String = "",
    val wifiAdbStatus: String = "UNKNOWN",
    val recoveryCount: Int = 0,
    val consecutiveFailures: Int = 0,
    val lastError: String = "",
    val battery: BatteryInfo = BatteryInfo(),
    val startedAtEpochMs: Long = 0
) {
    val handshakeGlobalProxyApplied get() = proxyStatus == ProxyStatus.APPLIED
    val isReady: Boolean get() = serviceRunning && socksListening && socksServing

    fun uptimeSeconds(nowMs: Long = System.currentTimeMillis()): Long =
        if (startedAtEpochMs > 0 && serviceRunning) ((nowMs - startedAtEpochMs) / 1000L).coerceAtLeast(0L) else 0L
}

object RuntimeStateStore {
    private val _state = MutableStateFlow(RuntimeSnapshot())
    val state: StateFlow<RuntimeSnapshot> = _state.asStateFlow()

    fun update(transform: (RuntimeSnapshot) -> RuntimeSnapshot) {
        _state.update(transform)
    }

    fun resetStopped() {
        _state.update {
            RuntimeSnapshot(
                serviceRunning = false,
                keepaliveEnabled = it.keepaliveEnabled,
                appLayerProbeEnabled = it.appLayerProbeEnabled,
                strictVpnBinding = it.strictVpnBinding,
                handshakeProxyActive = false,
                proxyStatus = it.proxyStatus,
                proxyChangeInProgress = it.proxyChangeInProgress,
                proxyCleanupPending = it.proxyCleanupPending,
                engineState = EngineState.STOPPED,
                wifiAdbStatus = it.wifiAdbStatus,
                battery = it.battery
            )
        }
    }
}
