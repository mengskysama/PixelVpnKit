package dev.pvk.pixelvpnkit.vpn

import dev.pvk.pixelvpnkit.control.RecoveryExecutor
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.EngineState
import dev.pvk.pixelvpnkit.socks5.SessionRegistry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

data class VerifiedVpnHandle(
    val snapshot: VpnSnapshot,
    val binder: OutboundSocketBinder,
    val resolver: HostResolver
)

data class EngineCallbacks(
    val onStateChanged: (EngineState) -> Unit = {},
    val onVerified: (handle: VerifiedVpnHandle, trace: ExitTraceResult?) -> Unit = { _, _ -> },
    val onExitTraceResult: (ExitTraceResult) -> Unit = {},
    val onRecoveryTriggered: (recoveryCount: Int, consecutiveFailures: Int, reason: String) -> Unit = { _, _, _ -> },
    val onError: (String) -> Unit = {}
)

/**
 * Core Mode-A VPN Keepalive & Self-Healing Finite State Machine (FSM).
 * Acts as VpnOutboundGate for Socks5Server (fail-closed unless SERVING when strictVpnBinding=true).
 */
class VpnRecoveryEngine(
    private val configProvider: () -> AppConfig,
    private val vpnFlow: StateFlow<VpnSnapshot?>,
    private val sessionRegistry: SessionRegistry,
    private val tunnelProbe: TunnelProbe,
    private val executorsProvider: () -> List<RecoveryExecutor>,
    private val handleFactory: (VpnSnapshot, AppConfig) -> VerifiedVpnHandle = { snap, _ ->
        val binder = AndroidVpnBinder(snap)
        val resolver = AndroidVpnDnsResolver(snap, binder)
        VerifiedVpnHandle(snap, binder, resolver)
    },
    private val callbacks: EngineCallbacks = EngineCallbacks(),
    private val backoffScheduleSec: List<Long> = listOf(5L, 15L, 30L, 60L, 300L),
    private val waitVpnGraceMs: Long = 6_000L,
    private val alwaysOnGraceMs: Long = 3_000L,
    private val reconnectWaitMs: Long = 15_000L,
    private val probeMaxRetries: Int = 3,
    private val probeRetryDelayMs: Long = 2_000L,
    private val autoReconnectAllowedProvider: () -> Boolean = { true }
) : VpnOutboundGate {

    private fun isAutoReconnectActive(cfg: AppConfig = configProvider()): Boolean =
        cfg.keepaliveEnabled && autoReconnectAllowedProvider()

    private sealed class Signal {
        data object VpnLost : Signal()
        data object VpnAvailable : Signal()
        data object ProbeNow : Signal()
        data object ForceRecover : Signal()
        data object ConfigChanged : Signal()
    }

    private val verifiedRef = AtomicReference<VerifiedVpnHandle?>(null)
    private val stateRef = AtomicReference(EngineState.STOPPED)
    private val forcePending = AtomicBoolean()
    private val invalidations = AtomicInteger()
    private val signalChannel = Channel<Signal>(Channel.CONFLATED)

    private val recoveryCount = AtomicInteger(0)
    private val consecutiveFailures = AtomicInteger(0)

    private var mainJob: Job? = null
    private var collectorJob: Job? = null

    val currentState: EngineState get() = stateRef.get()

    override fun currentRoute(): OutboundRoute? {
        val state = currentState
        if (state == EngineState.STOPPED) return null
        if (!configProvider().strictVpnBinding) return OutboundRoute(SystemDefaultBinder, SystemHostResolver)
        val handle = verifiedRef.get() ?: return null
        if (state != EngineState.SERVING || !handle.snapshot.sameBinding(vpnFlow.value)) return null
        return OutboundRoute(handle.binder, handle.resolver)
    }

    override fun currentBinder() = currentRoute()?.binder
    override fun currentDnsResolver() = currentRoute()?.resolver

    fun start(scope: CoroutineScope) {
        if (mainJob?.isActive == true) return
        transition(EngineState.BOOT)

        val initial = vpnFlow.value
        collectorJob = scope.launch(Dispatchers.Default) {
            var previous = initial
            vpnFlow.collect { snap ->
                if (snap == null && previous != null) {
                    onVpnLostImmediate("network_callback_on_lost")
                } else if (snap != null && !snap.sameBinding(previous)) {
                    val handle = verifiedRef.get()
                    if (handle != null && !handle.snapshot.sameBinding(snap) &&
                        verifiedRef.compareAndSet(handle, null)
                    ) {
                        if (configProvider().strictVpnBinding) sessionRegistry.killAll("vpn_replaced")
                    }
                    signalChannel.trySend(Signal.VpnAvailable)
                }
                previous = snap
            }
        }

        mainJob = scope.launch(Dispatchers.IO) {
            runLoop()
        }
    }

    fun stop() {
        mainJob?.cancel()
        collectorJob?.cancel()
        mainJob = null
        collectorJob = null
        closeGateAndKill("engine_stopped", forceKillSessions = true)
        transition(EngineState.STOPPED)
    }

    /**
     * Synchronous millisecond kill-switch hook invoked directly from ConnectivityManager.onLost.
     */
    fun onVpnLostImmediate(reason: String) {
        invalidations.incrementAndGet()
        val strict = configProvider().strictVpnBinding
        val wasOpen = verifiedRef.getAndSet(null) != null
        val killed = if (strict) sessionRegistry.killAll(reason) else 0
        if (wasOpen || killed > 0) {
            if (strict) {
                AppLog.w("FSM", "Immediate fail-closed triggered ($reason, killed=$killed)")
            } else {
                AppLog.i("FSM", "VPN lost ($reason); strictVpnBinding=false so SOCKS5 stays online")
            }
        }
        signalChannel.trySend(Signal.VpnLost)
    }

    fun requestProbeNow() {
        signalChannel.trySend(Signal.ProbeNow)
    }

    fun requestForceRecover() {
        forcePending.set(true)
        closeGateAndKill("manual_force_recover")
        signalChannel.trySend(Signal.ForceRecover)
    }

    fun notifyConfigChanged() {
        signalChannel.trySend(Signal.ConfigChanged)
    }

    private suspend fun runLoop() {
        transition(EngineState.WAIT_VPN)

        while (kotlinx.coroutines.currentCoroutineContext().isActive) {
            if (forcePending.getAndSet(false)) transition(EngineState.RECOVERING)
            when (stateRef.get()) {
                EngineState.BOOT, EngineState.WAIT_VPN -> {
                    val snap = vpnFlow.value
                    if (snap != null) {
                        transition(EngineState.VERIFYING)
                    } else {
                        val sig = withTimeoutOrNull(waitVpnGraceMs) { signalChannel.receive() }
                        if (vpnFlow.value != null) {
                            transition(EngineState.VERIFYING)
                        } else if (forcePending.get() || (sig == null && isAutoReconnectActive())) {
                            transition(EngineState.RECOVERING)
                        }
                    }
                }

                EngineState.VERIFYING -> {
                    val snap = vpnFlow.value
                    val cfg = configProvider()
                    if (snap == null) {
                        closeGateAndKill("vpn_disappeared_during_verify")
                        transition(if (isAutoReconnectActive(cfg)) EngineState.RECOVERING else EngineState.WAIT_VPN)
                        continue
                    }

                    val epoch = invalidations.get()
                    val handle = try {
                        handleFactory(snap, cfg)
                    } catch (e: Exception) {
                        val msg = "Failed to build VPN binder: ${e.message}"
                        AppLog.e("FSM", msg, e)
                        callbacks.onError(msg)
                        transition(if (isAutoReconnectActive(cfg)) EngineState.RECOVERING else EngineState.COOLDOWN)
                        continue
                    }

                    val trace: ExitTraceResult? = if (cfg.appLayerProbeEnabled) {
                        val res = probeExitTraceWithRetry(handle, "VERIFYING")
                        if (!snap.sameBinding(vpnFlow.value) && vpnFlow.value != null) continue
                        if (!res.ok) {
                            if (vpnFlow.value == null) {
                                closeGateAndKill("vpn_dropped_during_verify")
                                transition(if (isAutoReconnectActive()) EngineState.RECOVERING else EngineState.WAIT_VPN)
                            } else {
                                val msg = "1.1.1.1 verify failed (retried $probeMaxRetries): ${res.error}"
                                AppLog.w("FSM", msg)
                                callbacks.onError(msg)
                                transition(if (isAutoReconnectActive()) EngineState.RECOVERING else EngineState.COOLDOWN)
                            }
                            continue
                        }
                        res
                    } else {
                        null
                    }

                    // Double-check VPN didn't drop while probes were running
                    if (vpnFlow.value == null) {
                        closeGateAndKill("vpn_dropped_after_verify")
                        transition(if (isAutoReconnectActive()) EngineState.RECOVERING else EngineState.WAIT_VPN)
                        continue
                    }

                    if (epoch != invalidations.get() || !snap.sameBinding(vpnFlow.value)) continue
                    verifiedRef.set(handle)
                    if (epoch != invalidations.get() || !snap.sameBinding(vpnFlow.value)) {
                        verifiedRef.compareAndSet(handle, null)
                        continue
                    }
                    consecutiveFailures.set(0)
                    transition(EngineState.SERVING)
                    callbacks.onVerified(handle, trace)
                    if (trace != null) {
                        AppLog.i(
                            "FSM",
                            "SERVING via ${handle.binder.effectiveMode} | exit=${trace.ip} (${trace.loc}/${trace.colo}) | TCP connect=${trace.tcpConnectLatencyMs}ms"
                        )
                    } else {
                        AppLog.i(
                            "FSM",
                            "SERVING via ${handle.binder.effectiveMode} (VPN interface only, app-layer probe off)"
                        )
                    }
                }

                EngineState.SERVING -> {
                    val cfg = configProvider()
                    val intervalMs = cfg.keepaliveIntervalSec * 1000L
                    val sig = withTimeoutOrNull(intervalMs) { signalChannel.receive() }

                    if (forcePending.get()) continue
                    val activeHandle = verifiedRef.get()
                    val current = vpnFlow.value
                    if (current == null) {
                        transition(EngineState.DEGRADED)
                        continue
                    }
                    if (activeHandle == null || !activeHandle.snapshot.sameBinding(current)) {
                        closeGateAndKill("vpn_changed")
                        transition(EngineState.VERIFYING)
                        continue
                    }
                    if (sig != null && sig != Signal.ProbeNow) continue

                    // Only run periodic 1.1.1.1 probe when BOTH auto-reconnect is active AND app-layer probe is enabled
                    // (manual ProbeNow always runs on demand)
                    if ((!isAutoReconnectActive(cfg) || !cfg.appLayerProbeEnabled) && sig != Signal.ProbeNow) {
                        continue
                    }

                    // Probe 1.1.1.1/cdn-cgi/trace over VPN (10s timeout, up to 3 retries)
                    val trace = probeExitTraceWithRetry(activeHandle, "KEEPALIVE")
                    if (!activeHandle.snapshot.sameBinding(vpnFlow.value) || verifiedRef.get() !== activeHandle) {
                        closeGateAndKill("vpn_changed_during_probe")
                        transition(if (vpnFlow.value == null) EngineState.DEGRADED else EngineState.VERIFYING)
                        continue
                    }
                    if (!trace.ok) {
                        val msg = "1.1.1.1 probe failed (retried $probeMaxRetries): ${trace.error}"
                        AppLog.w("FSM", msg)
                        callbacks.onError(msg)
                        transition(EngineState.DEGRADED)
                    }
                }

                EngineState.DEGRADED -> {
                    closeGateAndKill("fsm_degraded")
                    if (isAutoReconnectActive()) {
                        transition(EngineState.RECOVERING)
                    } else {
                        AppLog.i("FSM", "Auto-reconnect disabled or paused (off Wi-Fi); waiting passively in WAIT_VPN")
                        transition(EngineState.WAIT_VPN)
                    }
                }

                EngineState.RECOVERING -> {
                    closeGateAndKill("fsm_recovering")
                    val cfg = configProvider()
                    val recCount = recoveryCount.incrementAndGet()
                    val failCount = consecutiveFailures.incrementAndGet()
                    callbacks.onRecoveryTriggered(recCount, failCount, "vpn_down_or_degraded")

                    // Step 1: Give Android native Always-on VPN a short grace window first
                    if (vpnFlow.value == null && alwaysOnGraceMs > 0) {
                        AppLog.i("FSM", "Waiting ${alwaysOnGraceMs}ms for native Always-on VPN...")
                        delay(alwaysOnGraceMs)
                        if (vpnFlow.value != null) {
                            AppLog.i("FSM", "VPN appeared during Always-on grace window; verifying")
                            transition(EngineState.VERIFYING)
                            continue
                        }
                    }

                    // Step 2: run the wireless ADB executor when ready.
                    val readyExec = executorsProvider().firstOrNull { it.isReady() }
                    if (readyExec == null) {
                        val msg = "No ready recovery executor (Wireless ADB offline); waiting for Always-on VPN"
                        AppLog.w("FSM", msg)
                        callbacks.onError(msg)
                        transition(EngineState.COOLDOWN)
                        continue
                    }

                    val actionOk = if (failCount == 1) {
                        AppLog.i("FSM", "Attempt #$failCount: softReconnect via ${readyExec.name}")
                        readyExec.softReconnect(cfg.wildlifeTileComponent)
                            || readyExec.forceRestartWildlife(cfg.wildlifeTileComponent)
                    } else {
                        AppLog.w("FSM", "Attempt #$failCount: forceRestartWildlife via ${readyExec.name}")
                        readyExec.forceRestartWildlife(cfg.wildlifeTileComponent)
                    }

                    if (!actionOk) {
                        AppLog.w("FSM", "Recovery action returned false via ${readyExec.name}")
                    }
                    transition(EngineState.WAIT_RECONNECT)
                }

                EngineState.WAIT_RECONNECT -> {
                    val deadline = System.currentTimeMillis() + reconnectWaitMs
                    var found = false
                    while (System.currentTimeMillis() < deadline && kotlinx.coroutines.currentCoroutineContext().isActive) {
                        if (vpnFlow.value != null) {
                            // Brief stabilization delay before first HTTPS probe
                            delay(1_500L)
                            found = vpnFlow.value != null
                            break
                        }
                        delay(500L)
                    }
                    if (found) {
                        transition(EngineState.VERIFYING)
                    } else {
                        transition(EngineState.COOLDOWN)
                    }
                }

                EngineState.COOLDOWN -> {
                    val idx = (consecutiveFailures.get() - 1).coerceIn(0, backoffScheduleSec.lastIndex)
                    val waitSec = backoffScheduleSec[idx]
                    AppLog.i("FSM", "Cooldown for ${waitSec}s before next check (failures=${consecutiveFailures.get()})")
                    // Drain any stale VpnLost signal before waiting so cooldown is respected
                    while (signalChannel.tryReceive().isSuccess) { /* discard stale */ }
                    val deadline = System.currentTimeMillis() + waitSec * 1000L
                    var forceNow = forcePending.get()
                    while (!forceNow && System.currentTimeMillis() < deadline && kotlinx.coroutines.currentCoroutineContext().isActive) {
                        val remaining = (deadline - System.currentTimeMillis()).coerceAtLeast(1L)
                        val sig = withTimeoutOrNull(remaining) { signalChannel.receive() }
                        if (forcePending.get()) {
                            forceNow = true
                            break
                        }
                        if (sig == Signal.VpnAvailable || sig == Signal.ConfigChanged) break
                        // Ignore stale Signal.VpnLost / Signal.ProbeNow during cooldown
                    }
                    if (forceNow) {
                        transition(EngineState.RECOVERING)
                    } else {
                        transition(EngineState.WAIT_VPN)
                    }
                }

                EngineState.STOPPED -> break
            }
        }
    }

    private suspend fun probeExitTraceWithRetry(
        handle: VerifiedVpnHandle,
        phase: String
    ): ExitTraceResult {
        var lastResult = ExitTraceResult(ok = false, error = "not_run")
        val totalAttempts = 1 + probeMaxRetries.coerceAtLeast(0)
        for (attempt in 1..totalAttempts) {
            if (!handle.snapshot.sameBinding(vpnFlow.value) || forcePending.get()) {
                return ExitTraceResult(ok = false, error = "VPN disconnected during probe")
            }
            val trace = tunnelProbe.probeExitTrace(handle.binder, handle.resolver)
            if (!handle.snapshot.sameBinding(vpnFlow.value)) {
                return ExitTraceResult(ok = false, error = "VPN changed during probe")
            }
            callbacks.onExitTraceResult(trace)
            if (trace.ok) {
                return trace
            }
            lastResult = trace
            if (attempt < totalAttempts) {
                AppLog.w(
                    "FSM",
                    "[$phase] 1.1.1.1 probe failed (${trace.error}); retry $attempt/$probeMaxRetries"
                )
                callbacks.onError("1.1.1.1 probe retry $attempt/$probeMaxRetries: ${trace.error}")
                val sig = withTimeoutOrNull(probeRetryDelayMs) { signalChannel.receive() }
                if (sig == Signal.VpnLost || vpnFlow.value == null) {
                    return ExitTraceResult(ok = false, error = "VPN lost during probe retry")
                }
                if (forcePending.get()) {
                    return ExitTraceResult(ok = false, error = "Force recover requested")
                }
            }
        }
        return lastResult
    }

    private fun closeGateAndKill(reason: String, forceKillSessions: Boolean = false) {
        verifiedRef.set(null)
        if (forceKillSessions || configProvider().strictVpnBinding) {
            sessionRegistry.killAll(reason)
        }
    }

    private fun transition(next: EngineState) {
        val prev = stateRef.getAndSet(next)
        if (prev != next) {
            AppLog.i("FSM", "State: $prev -> $next")
            callbacks.onStateChanged(next)
        }
    }
}
