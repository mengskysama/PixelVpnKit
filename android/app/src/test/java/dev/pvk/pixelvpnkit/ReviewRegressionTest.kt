package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.HandshakeUpstreamType
import dev.pvk.pixelvpnkit.data.RuntimeSnapshot
import dev.pvk.pixelvpnkit.monitor.HealthHttpServer
import dev.pvk.pixelvpnkit.proxy.DirectUnderlyingSocketBinder
import dev.pvk.pixelvpnkit.proxy.HandshakeSplitProxyServer
import dev.pvk.pixelvpnkit.proxy.HandshakeUpstreamConfig
import dev.pvk.pixelvpnkit.socks5.SessionRegistry
import dev.pvk.pixelvpnkit.socks5.SessionType
import dev.pvk.pixelvpnkit.socks5.Socks5Server
import dev.pvk.pixelvpnkit.socks5.Socks5ServerConfig
import dev.pvk.pixelvpnkit.vpn.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class ReviewRegressionTest {
    private val local = "127.0.0.1"
    private val resolver = object : HostResolver {
        override suspend fun resolve(host: String) = listOf(InetAddress.getByName(local))
    }

    private fun snapshot(name: String) = VpnSnapshot(null, name, null, null, true)

    @Test
    fun replaceVpn() = runBlocking {
        val flow = MutableStateFlow<VpnSnapshot?>(snapshot("tun0"))
        val registry = SessionRegistry()
        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(appLayerProbeEnabled = false) },
            vpnFlow = flow,
            sessionRegistry = registry,
            tunnelProbe = object : TunnelProbe {
                override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver) =
                    error("Probe is disabled")
            },
            executorsProvider = { emptyList() },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, AndroidVpnBinder(snap), resolver) }
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        engine.start(scope)
        try {
            withTimeout(3000) { while (engine.currentBinder() == null) delay(5) }
            val original = engine.currentBinder()
            registry.register(SessionType.TCP) {}
            flow.value = snapshot("tun0").copy(validated = false)
            assertSame(original, engine.currentBinder())
            flow.value = snapshot("tun1")
            withTimeout(3000) {
                while ((engine.currentBinder() as? AndroidVpnBinder)?.snapshot?.interfaceName != "tun1") delay(5)
            }
            assertEquals(0, registry.activeTcp)
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    @Test
    fun lateProbeCannotVerifyReplacedNetwork() = runBlocking {
        val flow = MutableStateFlow<VpnSnapshot?>(snapshot("tun0"))
        val entered = CompletableDeferred<Unit>()
        val resume = CompletableDeferred<Unit>()
        val verified = java.util.concurrent.ConcurrentLinkedQueue<String>()
        val engine = VpnRecoveryEngine(
            configProvider = { AppConfig(appLayerProbeEnabled = true) },
            vpnFlow = flow,
            sessionRegistry = SessionRegistry(),
            tunnelProbe = object : TunnelProbe {
                override suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver): ExitTraceResult {
                    if ((binder as AndroidVpnBinder).snapshot.interfaceName == "tun0") {
                        entered.complete(Unit)
                        resume.await()
                    }
                    return ExitTraceResult(ok = true)
                }
            },
            executorsProvider = { emptyList() },
            handleFactory = { snap, _ -> VerifiedVpnHandle(snap, AndroidVpnBinder(snap), resolver) },
            callbacks = EngineCallbacks(onVerified = { handle, _ -> verified.add(handle.snapshot.interfaceName) })
        )
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        engine.start(scope)
        try {
            withTimeout(3000) {
                entered.await()
                flow.value = snapshot("tun1")
                resume.complete(Unit)
                while (verified.isEmpty()) delay(5)
            }
            assertEquals(listOf("tun1"), verified.toList())
        } finally {
            engine.stop()
            scope.cancel()
        }
    }

    private fun withServer(
        initial: OutboundSocketBinder,
        block: (Socket, SessionRegistry, AtomicReference<OutboundSocketBinder>) -> Unit
    ) {
        val current = AtomicReference(initial)
        val gate = object : VpnOutboundGate {
            override fun currentBinder() = current.get()
            override fun currentDnsResolver() = resolver
        }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val registry = SessionRegistry()
        val server = Socks5Server(
            Socks5ServerConfig(listenHost = local, listenPort = 0, authEnabled = false),
            gate, registry, scope
        )
        server.start()
        try {
            Socket(local, server.boundPort).use { sock ->
                sock.soTimeout = 3000
                sock.outputStream.write(byteArrayOf(5, 1, 0))
                assertArrayEquals(byteArrayOf(5, 0), sock.inputStream.readNBytes(2))
                block(sock, registry, current)
            }
        } finally {
            server.stop()
            scope.cancel()
        }
    }

    @Test fun strictDuringTcpBind() = switchDuringBind(1)
    @Test fun strictDuringUdpBind() = switchDuringBind(3)

    private fun switchDuringBind(command: Byte) {
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val old = object : OutboundSocketBinder by SystemDefaultBinder {
            private fun pause() {
                entered.countDown()
                check(resume.await(5, TimeUnit.SECONDS))
            }
            override fun bindTcpChannel(channel: SocketChannel, targetAddress: InetAddress) = pause()
            override fun bindUdpChannel(channel: DatagramChannel, ipv6: Boolean) = pause()
        }
        withServer(old) { client, registry, current ->
            ServerSocket(0, 1, InetAddress.getByName(local)).use { target ->
                val port = target.localPort
                client.outputStream.write(byteArrayOf(
                    5, command, 0, 1, 127, 0, 0, 1, (port shr 8).toByte(), port.toByte()
                ))
                try {
                    assertTrue(entered.await(3, TimeUnit.SECONDS))
                    current.set(AndroidVpnBinder(snapshot("tun1")))
                    assertEquals(1, registry.killAll("strict_vpn_binding_enabled"))
                } finally {
                    resume.countDown()
                }
                assertEquals(-1, client.inputStream.read())
            }
        }
    }

    @Test
    fun invalidationRejectsLateHandoffsAndPreservesNewCounts() {
        val registry = SessionRegistry()
        val old = registry.generation
        registry.register(SessionType.TCP) { registry.register(SessionType.UDP) {} }
        registry.killAll("replaced")
        assertNull(registry.registerIfCurrent(old, SessionType.TCP) {})
        assertEquals(1, registry.activeUdp)
        assertEquals(0, registry.activeTcp)
    }

    @Test
    fun routedConcurrency() {
        val mock = ServerSocket(0, 32, InetAddress.getByName(local))
        val proxy = HandshakeSplitProxyServer(
            listenPort = 0,
            upstreamConfigProvider = { HandshakeUpstreamConfig(HandshakeUpstreamType.SOCKS5, local, mock.localPort) },
            underlyingBinder = DirectUnderlyingSocketBinder,
            maxRoutedSessions = 17
        )
        val sockets = mutableListOf<Socket>()
        val request = "CONNECT play.googleapis.com:443 HTTP/1.1\r\nHost: play.googleapis.com:443\r\n\r\n"
        proxy.start()
        try {
            mock.soTimeout = 3000
            repeat(17) {
                val client = Socket(local, proxy.boundPort)
                sockets.add(client)
                client.soTimeout = 3000
                client.outputStream.write(request.toByteArray())
                val server = mock.accept()
                sockets.add(server)
                server.soTimeout = 3000
                val input = server.inputStream
                input.readNBytes(3)
                server.outputStream.write(byteArrayOf(5, 0))
                input.readNBytes(4)
                input.readNBytes(input.read() + 2)
                server.outputStream.write(byteArrayOf(5, 0, 0, 1, 127, 0, 0, 1, 0, 0))
                val reader = client.inputStream.bufferedReader()
                assertTrue(reader.readLine().contains("200"))
                reader.readLine()
                server.outputStream.write("ok\n".toByteArray())
                assertEquals("ok", reader.readLine())
            }
            Socket(local, proxy.boundPort).use { extra ->
                extra.soTimeout = 3000
                extra.outputStream.write(request.toByteArray())
                assertEquals("HTTP/1.1 503 Service Unavailable", extra.inputStream.bufferedReader().readLine())
            }
        } finally {
            sockets.forEach { it.close() }
            mock.close()
            proxy.stop()
        }
    }

    @Test
    fun closeChannelOnBindFailure() {
        val captured = AtomicReference<SocketChannel>()
        val binder = object : OutboundSocketBinder by SystemDefaultBinder {
            override fun bindTcpChannel(channel: SocketChannel, targetAddress: InetAddress) {
                captured.set(channel)
                throw IOException("No matching VPN address")
            }
        }
        withServer(binder) { sock, _, _ ->
            sock.outputStream.write(byteArrayOf(5, 1, 0, 1, 127, 0, 0, 1, 0, 80))
            assertEquals(3, sock.inputStream.readNBytes(10)[1].toInt())
            assertFalse(captured.get().isOpen)
        }
    }

    @Test
    fun unhealthyIfNotListening() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val port = ServerSocket(0, 1, InetAddress.getByName(local)).use { it.localPort }
        val snapshot = RuntimeSnapshot(serviceRunning = true, strictVpnBinding = false, socksServing = true)
        val health = HealthHttpServer(local, port, { snapshot }, scope)
        health.start()
        try {
            assertFalse(health.isLocalPeer(InetAddress.getByName("203.0.113.42")))
            assertTrue(health.isLocalPeer(InetAddress.getByName("192.168.0.1")))
            Socket(local, port).use { sock ->
                sock.soTimeout = 3000
                sock.outputStream.write("GET /health HTTP/1.0\r\n\r\n".toByteArray())
                val body = sock.inputStream.bufferedReader().readText()
                assertTrue(body.startsWith("HTTP/1.1 503 Service Unavailable"))
                assertTrue(body.contains("\"socks_serving\": false"))
            }
        } finally {
            health.stop()
            scope.cancel()
        }
    }
}
