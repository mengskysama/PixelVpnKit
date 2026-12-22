package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.control.RecoveryExecutor
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.EngineState
import dev.pvk.pixelvpnkit.socks5.SessionRegistry
import dev.pvk.pixelvpnkit.socks5.SessionType
import dev.pvk.pixelvpnkit.vpn.ExitTraceResult
import dev.pvk.pixelvpnkit.vpn.HostResolver
import dev.pvk.pixelvpnkit.vpn.OutboundSocketBinder
import dev.pvk.pixelvpnkit.vpn.TunnelProbe
import dev.pvk.pixelvpnkit.vpn.VerifiedVpnHandle
import dev.pvk.pixelvpnkit.vpn.VpnRecoveryEngine
import dev.pvk.pixelvpnkit.vpn.VpnSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class VpnRecoveryEngineTest {

    private val dummyBinder = object : OutboundSocketBinder {
        override val effectiveMode: String = "TEST_MOCK"
        override fun bindTcpSocket(socket: Socket, targetAddress: InetAddress) = Unit
        override fun bindUdpSocket(socket: DatagramSocket, ipv6: Boolean) = Unit
    }

    private val dummyResolver = object : HostResolver {
        override suspend fun resolve(host: String): List<InetAddress> = listOf(InetAddress.getByName("1.1.1.1"))
    }

    private fun fakeVpnSnapshot() = VpnSnapshot(
        network = null,
        interfaceName = "tun0",
        localIpv4 = InetAddress.getByName("10.0.0.2") as Inet4Address,
        localIpv6 = null,
        validated = true
    )

    @Test
    fun transitionsToServingAndRecoversWhenVpnDrops() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(fakeVpnSnapshot())
        val registry = SessionRegistry()
        val forceRestartCalls = AtomicInteger(0)

        val executor = object : RecoveryExecutor {
            override val name: String = "FakeWifiAdb"
            override fun isReady(): Boolean = true
            override fun statusSummary(): String = "READY"
            override suspend fun isWildlifeVpnOwner(): Boolean = true
            override suspend fun softReconnect(tileComponent: String): Boolean = false
            override suspend fun forceRestartWildlife(tileComponent: String): Boolean {
                forceRestartCalls.incrementAndGet()
                vpnFlow.value = fakeVpnSnapshot()
                return true
            }
        }

        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver) =
                ExitTraceResult(ok = true, ip = "34.100.10.5", loc = "US", colo = "LAX", latencyMs = 40)
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(keepaliveEnabled = true, keepaliveIntervalSec = 10) },
            vpnFlow = vpnFlow,
            sessionRegistry = registry,
            tunnelProbe = probe,
            executorsProvider = { listOf(executor) },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(1L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 100L,
            reconnectWaitMs = 3_000L,
            probeRetryDelayMs = 50L
        )

        engine.start(scope)
        try {
            waitUntil(3000) { engine.currentState == EngineState.SERVING }
            assertEquals(EngineState.SERVING, engine.currentState)
            assertNotNull(engine.currentBinder())

            val sessionClosed = AtomicBoolean(false)
            registry.register(SessionType.TCP) { sessionClosed.set(true) }
            vpnFlow.value = null
            engine.onVpnLostImmediate("test_drop")

            assertNull(engine.currentBinder())
            assertTrue(sessionClosed.get())

            waitUntil(5000) { forceRestartCalls.get() >= 1 && engine.currentState == EngineState.SERVING }
            assertTrue(forceRestartCalls.get() >= 1)
            assertEquals(EngineState.SERVING, engine.currentState)
            assertNotNull(engine.currentBinder())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun servesAnyActiveVpnWithoutWildlifeOwnerCheck() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(fakeVpnSnapshot())
        val executor = object : RecoveryExecutor {
            override val name: String = "FakeWifiAdb"
            override fun isReady(): Boolean = true
            override fun statusSummary(): String = "READY"
            override suspend fun isWildlifeVpnOwner(): Boolean = false // Non-Google VPN
            override suspend fun softReconnect(tileComponent: String): Boolean = false
            override suspend fun forceRestartWildlife(tileComponent: String): Boolean = false
        }
        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver) =
                ExitTraceResult(ok = true, ip = "1.2.3.4", loc = "US", colo = "SJC", latencyMs = 25)
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig() },
            vpnFlow = vpnFlow,
            sessionRegistry = SessionRegistry(),
            tunnelProbe = probe,
            executorsProvider = { listOf(executor) },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(10L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 50L,
            reconnectWaitMs = 500L,
            probeRetryDelayMs = 50L
        )
        engine.start(scope)
        try {
            waitUntil(2000) { engine.currentState == EngineState.SERVING }
            assertEquals(EngineState.SERVING, engine.currentState)
            assertNotNull(engine.currentBinder())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun retriesThreeTimesBeforeDegradingAndSucceedsOnThirdRetry() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(fakeVpnSnapshot())
        val attempts = AtomicInteger(0)
        val forceCalls = AtomicInteger(0)

        val executor = object : RecoveryExecutor {
            override val name: String = "FakeWifiAdb"
            override fun isReady(): Boolean = true
            override fun statusSummary(): String = "READY"
            override suspend fun isWildlifeVpnOwner(): Boolean = true
            override suspend fun softReconnect(tileComponent: String): Boolean = false
            override suspend fun forceRestartWildlife(tileComponent: String): Boolean {
                forceCalls.incrementAndGet()
                return true
            }
        }

        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver): ExitTraceResult {
                val n = attempts.incrementAndGet()
                // Attempt 1 (VERIFYING): pass
                if (n == 1) return ExitTraceResult(ok = true, ip = "34.1.2.3", loc = "US", colo = "SJC", latencyMs = 20)
                // Attempts 2, 3, 4 (initial + retry 1 + retry 2): fail; Attempt 5 (retry 3): succeed!
                if (n in 2..4) return ExitTraceResult(ok = false, latencyMs = 10_000, error = "SocketTimeoutException")
                return ExitTraceResult(ok = true, ip = "34.1.2.3", loc = "US", colo = "SJC", latencyMs = 30)
            }
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(keepaliveEnabled = true, keepaliveIntervalSec = 60) },
            vpnFlow = vpnFlow,
            sessionRegistry = SessionRegistry(),
            tunnelProbe = probe,
            executorsProvider = { listOf(executor) },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(1L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 50L,
            reconnectWaitMs = 500L,
            probeMaxRetries = 3,
            probeRetryDelayMs = 40L
        )
        engine.start(scope)
        try {
            waitUntil(2000) { engine.currentState == EngineState.SERVING }
            assertEquals(EngineState.SERVING, engine.currentState)

            // Trigger probe: initial fails + 2 retries fail + 3rd retry succeeds => must stay SERVING with 0 recoveries
            engine.requestProbeNow()
            waitUntil(3000) { attempts.get() >= 5 }
            delay(150)
            assertEquals(5, attempts.get())
            assertEquals(EngineState.SERVING, engine.currentState)
            assertEquals(0, forceCalls.get())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun degradesAndRecoversAfterAllThreeRetriesFail() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(fakeVpnSnapshot())
        val attempts = AtomicInteger(0)
        val forceCalls = AtomicInteger(0)

        val executor = object : RecoveryExecutor {
            override val name: String = "FakeWifiAdb"
            override fun isReady(): Boolean = true
            override fun statusSummary(): String = "READY"
            override suspend fun isWildlifeVpnOwner(): Boolean = true
            override suspend fun softReconnect(tileComponent: String): Boolean = false
            override suspend fun forceRestartWildlife(tileComponent: String): Boolean {
                forceCalls.incrementAndGet()
                return true
            }
        }

        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver): ExitTraceResult {
                val n = attempts.incrementAndGet()
                // Attempt 1 (VERIFYING): pass
                if (n == 1) return ExitTraceResult(ok = true, ip = "34.1.2.3", loc = "US", colo = "SJC", latencyMs = 20)
                // Attempts 2..5 (initial + 3 retries): all fail; afterwards succeed on re-verify
                if (n in 2..5) return ExitTraceResult(ok = false, latencyMs = 10_000, error = "SocketTimeoutException")
                return ExitTraceResult(ok = true, ip = "34.1.2.4", loc = "US", colo = "LAX", latencyMs = 25)
            }
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(keepaliveEnabled = true, keepaliveIntervalSec = 60) },
            vpnFlow = vpnFlow,
            sessionRegistry = SessionRegistry(),
            tunnelProbe = probe,
            executorsProvider = { listOf(executor) },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(1L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 50L,
            reconnectWaitMs = 500L,
            probeMaxRetries = 3,
            probeRetryDelayMs = 30L
        )
        engine.start(scope)
        try {
            waitUntil(2000) { engine.currentState == EngineState.SERVING }
            engine.requestProbeNow()
            waitUntil(5000) { forceCalls.get() >= 1 && engine.currentState == EngineState.SERVING }
            assertEquals(1, forceCalls.get())
            assertTrue(attempts.get() >= 6)
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun whenKeepaliveDisabledStillFailsClosedWithoutAutoRecover() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(fakeVpnSnapshot())
        val forceCalls = AtomicInteger(0)
        val executor = object : RecoveryExecutor {
            override val name: String = "FakeWifiAdb"
            override fun isReady(): Boolean = true
            override fun statusSummary(): String = "READY"
            override suspend fun isWildlifeVpnOwner(): Boolean = true
            override suspend fun softReconnect(tileComponent: String): Boolean = false
            override suspend fun forceRestartWildlife(tileComponent: String): Boolean {
                forceCalls.incrementAndGet()
                return true
            }
        }
        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver) =
                ExitTraceResult(ok = true, ip = "34.1.2.3", loc = "US", colo = "SJC", latencyMs = 15)
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(keepaliveEnabled = false, keepaliveIntervalSec = 10) },
            vpnFlow = vpnFlow,
            sessionRegistry = SessionRegistry(),
            tunnelProbe = probe,
            executorsProvider = { listOf(executor) },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(1L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 50L,
            reconnectWaitMs = 500L,
            probeRetryDelayMs = 30L
        )
        engine.start(scope)
        try {
            waitUntil(2000) { engine.currentState == EngineState.SERVING }
            assertEquals(EngineState.SERVING, engine.currentState)

            vpnFlow.value = null
            engine.onVpnLostImmediate("test_manual_drop")
            assertNull(engine.currentBinder())

            delay(600)
            assertEquals(EngineState.WAIT_VPN, engine.currentState)
            assertEquals(0, forceCalls.get())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun whenKeepaliveDisabledAndVpnDropsMidVerifyDoesNotAutoRecover() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(fakeVpnSnapshot())
        val forceCalls = AtomicInteger(0)
        val executor = object : RecoveryExecutor {
            override val name: String = "FakeWifiAdb"
            override fun isReady(): Boolean = true
            override fun statusSummary(): String = "READY"
            override suspend fun isWildlifeVpnOwner(): Boolean = true
            override suspend fun softReconnect(tileComponent: String): Boolean = false
            override suspend fun forceRestartWildlife(tileComponent: String): Boolean {
                forceCalls.incrementAndGet()
                return true
            }
        }
        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver): ExitTraceResult {
                vpnFlow.value = null
                return ExitTraceResult(ok = true, ip = "34.1.2.3", loc = "US", colo = "SJC", latencyMs = 15)
            }
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(keepaliveEnabled = false, keepaliveIntervalSec = 10) },
            vpnFlow = vpnFlow,
            sessionRegistry = SessionRegistry(),
            tunnelProbe = probe,
            executorsProvider = { listOf(executor) },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(1L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 50L,
            reconnectWaitMs = 500L,
            probeRetryDelayMs = 30L
        )
        engine.start(scope)
        try {
            waitUntil(2000) { engine.currentState == EngineState.WAIT_VPN && vpnFlow.value == null }
            delay(500)
            assertEquals(EngineState.WAIT_VPN, engine.currentState)
            assertNull(engine.currentBinder())
            assertEquals(0, forceCalls.get())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun whenStrictVpnBindingDisabledSocksStaysOpenWithoutVpnAndDoesNotKillSessions() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(null)
        val registry = SessionRegistry()
        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver) =
                ExitTraceResult(ok = true, ip = "34.1.2.3", loc = "US", colo = "SJC", latencyMs = 10)
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(keepaliveEnabled = false, strictVpnBinding = false) },
            vpnFlow = vpnFlow,
            sessionRegistry = registry,
            tunnelProbe = probe,
            executorsProvider = { emptyList() },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(1L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 50L,
            reconnectWaitMs = 500L,
            probeRetryDelayMs = 30L
        )
        engine.start(scope)
        try {
            waitUntil(2000) { engine.currentState == EngineState.WAIT_VPN }
            val binder = engine.currentBinder()
            assertNotNull(binder)
            assertEquals("SYSTEM_DEFAULT", binder?.effectiveMode)
            assertNotNull(engine.currentDnsResolver())

            val sessionClosed = AtomicBoolean(false)
            registry.register(SessionType.TCP) { sessionClosed.set(true) }
            engine.onVpnLostImmediate("test_non_strict_drop")
            assertEquals(false, sessionClosed.get())
            assertNotNull(engine.currentBinder())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun whenAppLayerProbeDisabledSkipsHttpProbeAndStillRecoversOnVpnLost() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val vpnFlow = MutableStateFlow<VpnSnapshot?>(fakeVpnSnapshot())
        val probeCalls = AtomicInteger(0)
        val recoverCalls = AtomicInteger(0)

        val executor = object : RecoveryExecutor {
            override val name: String = "FakeWifiAdb"
            override fun isReady(): Boolean = true
            override fun statusSummary(): String = "READY"
            override suspend fun isWildlifeVpnOwner(): Boolean = true
            override suspend fun softReconnect(tileComponent: String): Boolean {
                recoverCalls.incrementAndGet()
                vpnFlow.value = fakeVpnSnapshot()
                return true
            }
            override suspend fun forceRestartWildlife(tileComponent: String): Boolean = false
        }

        val probe = object : TunnelProbe {
            override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver): ExitTraceResult {
                probeCalls.incrementAndGet()
                return ExitTraceResult(ok = false, error = "Should not be called")
            }
        }

        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(keepaliveEnabled = true, appLayerProbeEnabled = false, keepaliveIntervalSec = 1) },
            vpnFlow = vpnFlow,
            sessionRegistry = SessionRegistry(),
            tunnelProbe = probe,
            executorsProvider = { listOf(executor) },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, dummyBinder, dummyResolver) },
            backoffScheduleSec = listOf(1L),
            waitVpnGraceMs = 200L,
            alwaysOnGraceMs = 50L,
            reconnectWaitMs = 2_000L,
            probeRetryDelayMs = 30L
        )
        engine.start(scope)
        try {
            // Must reach SERVING purely via VPN interface without calling HTTP probe
            waitUntil(2000) { engine.currentState == EngineState.SERVING }
            assertEquals(EngineState.SERVING, engine.currentState)
            assertNotNull(engine.currentBinder())
            delay(1300) // exceed keepaliveIntervalSec=1 to verify periodic probe is also skipped
            assertEquals(0, probeCalls.get())

            // On VPN interface loss, must still fail-closed and auto-recover via softReconnect
            vpnFlow.value = null
            engine.onVpnLostImmediate("test_interface_drop")
            assertNull(engine.currentBinder())

            waitUntil(4000) { recoverCalls.get() >= 1 && engine.currentState == EngineState.SERVING }
            assertEquals(1, recoverCalls.get())
            assertEquals(EngineState.SERVING, engine.currentState)
            assertEquals(0, probeCalls.get())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    private suspend fun waitUntil(timeoutMs: Long, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            if (condition()) return
            delay(50)
        }
    }
}
