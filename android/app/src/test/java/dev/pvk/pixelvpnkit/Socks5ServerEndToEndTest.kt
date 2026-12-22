package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.socks5.SessionRegistry
import dev.pvk.pixelvpnkit.socks5.Socks5Codec
import dev.pvk.pixelvpnkit.socks5.Socks5Constants
import dev.pvk.pixelvpnkit.socks5.Socks5Server
import dev.pvk.pixelvpnkit.socks5.Socks5ServerConfig
import dev.pvk.pixelvpnkit.vpn.HostResolver
import dev.pvk.pixelvpnkit.vpn.OutboundSocketBinder
import dev.pvk.pixelvpnkit.vpn.VpnOutboundGate
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

class Socks5ServerEndToEndTest {

    @Test
    fun defaultCredentialsUsePvkAndFirstUuidSegment() {
        val app = AppConfig()
        val server = Socks5ServerConfig()
        val uuidSegment = Regex("[0-9a-f]{8}")
        assertEquals("pvk", app.username)
        assertEquals("pvk", server.username)
        assertTrue(uuidSegment.matches(app.password))
        assertTrue(uuidSegment.matches(server.password))
    }

    private class RecordingBinder : OutboundSocketBinder {
        val tcpBindCalls = AtomicInteger(0)
        val udpBindCalls = AtomicInteger(0)
        override val effectiveMode: String = "TEST_BINDER"

        override fun bindTcpSocket(socket: Socket, targetAddress: InetAddress) {
            tcpBindCalls.incrementAndGet()
        }

        override fun bindUdpSocket(socket: DatagramSocket, ipv6: Boolean) {
            udpBindCalls.incrementAndGet()
        }
    }

    private class ToggleableGate(
        private val binder: OutboundSocketBinder,
        val open: AtomicBoolean = AtomicBoolean(true)
    ) : VpnOutboundGate {
        private val resolver = object : HostResolver {
            override suspend fun resolve(host: String): List<InetAddress> =
                listOf(InetAddress.getByName("127.0.0.1"))
        }

        override fun currentBinder(): OutboundSocketBinder? = if (open.get()) binder else null
        override fun currentDnsResolver(): HostResolver? = if (open.get()) resolver else null
    }

    @Test
    fun rejectsUnauthenticatedClientWhenAuthEnabled() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val binder = RecordingBinder()
        val gate = ToggleableGate(binder)
        val server = Socks5Server(
            config = Socks5ServerConfig(
                listenHost = "127.0.0.1",
                listenPort = 0,
                authEnabled = true,
                username = "pvk",
                password = "secret"
            ),
            vpnGate = gate,
            sessionRegistry = SessionRegistry(),
            scope = scope
        )
        server.start()
        try {
            Socket("127.0.0.1", server.boundPort).use { sock ->
                sock.soTimeout = 3000
                // Offer only NO_AUTH (0x00)
                sock.outputStream.write(byteArrayOf(0x05, 0x01, 0x00))
                sock.outputStream.flush()
                val resp = ByteArray(2)
                Socks5Codec.readExact(sock.inputStream, resp)
                assertEquals(Socks5Constants.VERSION, resp[0])
                assertEquals(Socks5Constants.METHOD_NO_ACCEPTABLE, resp[1])
            }
            assertEquals(0, binder.tcpBindCalls.get())
        } finally {
            server.stop()
            scope.cancel()
        }
    }

    @Test
    fun failClosedGateRejectsWhenVpnDown() {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val binder = RecordingBinder()
        val gate = ToggleableGate(binder, AtomicBoolean(false)) // VPN DOWN
        val server = Socks5Server(
            config = Socks5ServerConfig(
                listenHost = "127.0.0.1",
                listenPort = 0,
                authEnabled = true,
                username = "pvk",
                password = "secret"
            ),
            vpnGate = gate,
            sessionRegistry = SessionRegistry(),
            scope = scope
        )
        server.start()
        try {
            Socket("127.0.0.1", server.boundPort).use { sock ->
                sock.soTimeout = 3000
                performAuth(sock.inputStream, sock.outputStream, "pvk", "secret", expectOk = true)
                // Send CONNECT 127.0.0.1:80
                sock.outputStream.write(byteArrayOf(0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80))
                sock.outputStream.flush()
                val header = ByteArray(4)
                Socks5Codec.readExact(sock.inputStream, header)
                assertEquals(Socks5Constants.REP_NETWORK_UNREACHABLE, header[1])
            }
            // Outbound socket MUST NEVER be dialed when VPN gate is closed
            assertEquals(0, binder.tcpBindCalls.get())
        } finally {
            server.stop()
            scope.cancel()
        }
    }

    @Test
    fun tcpConnectRelaysThroughVpnBinderAndKillAllSeversActiveSession() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val echoServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val echoThread = thread(isDaemon = true) {
            while (!echoServer.isClosed) {
                val conn = runCatching { echoServer.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    conn.use {
                        val buf = ByteArray(1024)
                        while (true) {
                            val n = runCatching { it.inputStream.read(buf) }.getOrDefault(-1)
                            if (n <= 0) break
                            it.outputStream.write(buf, 0, n)
                            it.outputStream.flush()
                        }
                    }
                }
            }
        }

        val binder = RecordingBinder()
        val gate = ToggleableGate(binder)
        val registry = SessionRegistry()
        val server = Socks5Server(
            config = Socks5ServerConfig(
                listenHost = "127.0.0.1",
                listenPort = 0,
                authEnabled = true,
                username = "pvk",
                password = "secret"
            ),
            vpnGate = gate,
            sessionRegistry = registry,
            scope = scope
        )
        server.start()
        try {
            val port = echoServer.localPort
            Socket("127.0.0.1", server.boundPort).use { sock ->
                sock.soTimeout = 3000
                performAuth(sock.inputStream, sock.outputStream, "pvk", "secret", expectOk = true)
                sock.outputStream.write(
                    byteArrayOf(
                        0x05, 0x01, 0x00, 0x01,
                        127, 0, 0, 1,
                        ((port ushr 8) and 0xFF).toByte(), (port and 0xFF).toByte()
                    )
                )
                sock.outputStream.flush()

                val reply = ByteArray(10)
                Socks5Codec.readExact(sock.inputStream, reply)
                assertEquals(Socks5Constants.REP_SUCCEEDED, reply[1])
                assertEquals(1, binder.tcpBindCalls.get())

                val msg = "hello-through-socks5".toByteArray()
                sock.outputStream.write(msg)
                sock.outputStream.flush()
                val echoed = ByteArray(msg.size)
                Socks5Codec.readExact(sock.inputStream, echoed)
                assertArrayEquals(msg, echoed)

                assertEquals(1, registry.activeTcp)

                // Simulate sudden VPN drop -> killAll must immediately sever the active stream
                val killed = registry.killAll("test_vpn_drop")
                assertEquals(1, killed)
                assertEquals(0, registry.activeTcp)

                // Next read must hit EOF or SocketException (not hang)
                val nextRead = runCatching { sock.inputStream.read() }.getOrDefault(-1)
                assertEquals(-1, nextRead)
            }
        } finally {
            server.stop()
            echoServer.close()
            echoThread.interrupt()
            scope.cancel()
        }
    }

    @Test
    fun udpAssociateRelaysThroughVpnBinderAndTearsDownOnControlClose() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val udpEcho = DatagramSocket(InetSocketAddress("127.0.0.1", 0))
        val udpEchoThread = thread(isDaemon = true) {
            val buf = ByteArray(2048)
            val pkt = DatagramPacket(buf, buf.size)
            while (!udpEcho.isClosed) {
                try {
                    pkt.length = buf.size
                    udpEcho.receive(pkt)
                    val resp = DatagramPacket(buf, 0, pkt.length, pkt.address, pkt.port)
                    udpEcho.send(resp)
                } catch (_: Exception) {
                    break
                }
            }
        }

        val binder = RecordingBinder()
        val gate = ToggleableGate(binder)
        val registry = SessionRegistry()
        val server = Socks5Server(
            config = Socks5ServerConfig(
                listenHost = "127.0.0.1",
                listenPort = 0,
                authEnabled = true,
                username = "pvk",
                password = "secret",
                udpIdleTimeoutMs = 30_000L
            ),
            vpnGate = gate,
            sessionRegistry = registry,
            scope = scope
        )
        server.start()
        try {
            val control = Socket("127.0.0.1", server.boundPort)
            control.soTimeout = 3000
            performAuth(control.inputStream, control.outputStream, "pvk", "secret", expectOk = true)

            // UDP ASSOCIATE 0.0.0.0:0
            control.outputStream.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
            control.outputStream.flush()

            val rep = ByteArray(10)
            Socks5Codec.readExact(control.inputStream, rep)
            assertEquals(Socks5Constants.REP_SUCCEEDED, rep[1])
            assertEquals(Socks5Constants.ATYP_IPV4, rep[3])
            val relayIp = InetAddress.getByAddress(rep.copyOfRange(4, 8))
            val relayPort = ((rep[8].toInt() and 0xFF) shl 8) or (rep[9].toInt() and 0xFF)
            assertNotEquals("0.0.0.0", relayIp.hostAddress)
            assertTrue(relayPort > 0)
            assertEquals(1, binder.udpBindCalls.get())
            assertEquals(1, registry.activeUdp)

            // Send SOCKS5-wrapped UDP packet to udpEcho via relay
            DatagramSocket(InetSocketAddress("127.0.0.1", 0)).use { clientUdp ->
                clientUdp.soTimeout = 3000
                val payload = "udp-echo-via-vpn".toByteArray()
                val wrapped = Socks5Codec.buildUdpDatagram(
                    InetAddress.getByName("127.0.0.1"),
                    udpEcho.localPort,
                    payload,
                    0,
                    payload.size
                )
                clientUdp.send(DatagramPacket(wrapped, wrapped.size, relayIp, relayPort))

                val recvBuf = ByteArray(2048)
                val recvPkt = DatagramPacket(recvBuf, recvBuf.size)
                clientUdp.receive(recvPkt)

                val parsed = Socks5Codec.parseUdpDatagram(recvBuf, recvPkt.length)
                assertNotNull(parsed)
                parsed!!
                assertEquals(udpEcho.localPort, parsed.destPort)
                assertArrayEquals(
                    payload,
                    recvBuf.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength)
                )
            }

            // Close TCP control socket -> UDP association must tear down automatically
            control.close()
            delay(300)
            assertEquals(0, registry.activeUdp)
        } finally {
            server.stop()
            udpEcho.close()
            udpEchoThread.interrupt()
            scope.cancel()
        }
    }

    @Test
    fun handles150ConcurrentTcpConnectionsWithoutStarvation() = runBlocking {
        // NIO single-selector echo server so the test itself doesn't spin 150 server threads
        val echoSelector = java.nio.channels.Selector.open()
        val echoSsc = java.nio.channels.ServerSocketChannel.open().apply {
            configureBlocking(false)
            bind(InetSocketAddress("127.0.0.1", 0), 256)
            register(echoSelector, java.nio.channels.SelectionKey.OP_ACCEPT)
        }
        val echoRunning = AtomicBoolean(true)
        val echoThread = thread(isDaemon = true) {
            val buf = java.nio.ByteBuffer.allocate(4096)
            while (echoRunning.get()) {
                echoSelector.select(200)
                val it = echoSelector.selectedKeys().iterator()
                while (it.hasNext()) {
                    val key = it.next()
                    it.remove()
                    if (!key.isValid) continue
                    if (key.isAcceptable) {
                        val ch = echoSsc.accept() ?: continue
                        ch.configureBlocking(false)
                        ch.register(echoSelector, java.nio.channels.SelectionKey.OP_READ)
                    } else if (key.isReadable) {
                        val ch = key.channel() as java.nio.channels.SocketChannel
                        buf.clear()
                        val n = runCatching { ch.read(buf) }.getOrDefault(-1)
                        if (n <= 0) {
                            runCatching { key.cancel(); ch.close() }
                        } else {
                            buf.flip()
                            try {
                                while (buf.hasRemaining()) {
                                    ch.write(buf)
                                }
                            } catch (_: Exception) {
                                runCatching { key.cancel(); ch.close() }
                            }
                        }
                    }
                }
            }
            runCatching { echoSsc.close(); echoSelector.close() }
        }

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val binder = RecordingBinder()
        val gate = ToggleableGate(binder)
        val registry = SessionRegistry()
        val server = Socks5Server(
            config = Socks5ServerConfig(
                listenHost = "127.0.0.1",
                listenPort = 0,
                authEnabled = false
            ),
            vpnGate = gate,
            sessionRegistry = registry,
            scope = scope
        )
        server.start()
        val sockets = mutableListOf<Socket>()
        try {
            val echoPort = echoSsc.socket().localPort
            val count = 150
            // Open 150 simultaneous TCP tunnels (far exceeding Dispatchers.IO's 64-thread limit!)
            for (i in 0 until count) {
                val sock = Socket("127.0.0.1", server.boundPort)
                sock.soTimeout = 3000
                // NO_AUTH greeting + CONNECT 127.0.0.1:echoPort
                sock.outputStream.write(byteArrayOf(0x05, 0x01, 0x00))
                sock.outputStream.flush()
                val greet = ByteArray(2)
                Socks5Codec.readExact(sock.inputStream, greet)
                assertEquals(Socks5Constants.METHOD_NO_AUTH, greet[1])

                sock.outputStream.write(
                    byteArrayOf(
                        0x05, 0x01, 0x00, 0x01,
                        127, 0, 0, 1,
                        ((echoPort ushr 8) and 0xFF).toByte(), (echoPort and 0xFF).toByte()
                    )
                )
                sock.outputStream.flush()
                val rep = ByteArray(10)
                Socks5Codec.readExact(sock.inputStream, rep)
                assertEquals(Socks5Constants.REP_SUCCEEDED, rep[1])
                sockets.add(sock)
            }

            assertEquals(count, registry.activeTcp)

            // Verify every single one of the 150 simultaneously-open tunnels relays data immediately
            for ((idx, sock) in sockets.withIndex()) {
                val payload = "nio-conn-$idx".toByteArray()
                sock.outputStream.write(payload)
                sock.outputStream.flush()
                val got = ByteArray(payload.size)
                Socks5Codec.readExact(sock.inputStream, got)
                assertArrayEquals(payload, got)
            }

            // Kill-switch must tear down all 150 sessions cleanly
            val killed = registry.killAll("stress_vpn_drop")
            assertEquals(count, killed)
            assertEquals(0, registry.activeTcp)
        } finally {
            sockets.forEach { runCatching { it.close() } }
            server.stop()
            echoRunning.set(false)
            echoSelector.wakeup()
            echoThread.join(1000)
            scope.cancel()
        }
    }

    @Test
    fun closesIdleRelayedTcpStreamAfterTimeout() = runBlocking {
        val echoServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val echoRunning = AtomicBoolean(true)
        val acceptedSockets = mutableListOf<Socket>()
        val echoThread = thread(isDaemon = true) {
            while (echoRunning.get()) {
                val s = runCatching { echoServer.accept() }.getOrNull() ?: break
                synchronized(acceptedSockets) { acceptedSockets.add(s) }
                thread(isDaemon = true) {
                    val buf = ByteArray(1024)
                    try {
                        while (echoRunning.get()) {
                            val n = s.getInputStream().read(buf)
                            if (n <= 0) break
                            s.getOutputStream().write(buf, 0, n)
                            s.getOutputStream().flush()
                        }
                    } catch (_: Exception) {
                    } finally {
                        runCatching { s.close() }
                    }
                }
            }
        }

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val binder = RecordingBinder()
        val gate = ToggleableGate(binder)
        val registry = SessionRegistry()
        val server = Socks5Server(
            config = Socks5ServerConfig(
                listenHost = "127.0.0.1",
                listenPort = 0,
                authEnabled = false,
                tcpIdleTimeoutMs = 500L
            ),
            vpnGate = gate,
            sessionRegistry = registry,
            scope = scope
        )
        server.start()
        val idleSock = Socket("127.0.0.1", server.boundPort)
        val activeSock = Socket("127.0.0.1", server.boundPort)
        try {
            val echoPort = echoServer.localPort
            for (sock in listOf(idleSock, activeSock)) {
                sock.soTimeout = 3000
                sock.outputStream.write(byteArrayOf(0x05, 0x01, 0x00))
                sock.outputStream.flush()
                val greet = ByteArray(2)
                Socks5Codec.readExact(sock.inputStream, greet)
                assertEquals(Socks5Constants.METHOD_NO_AUTH, greet[1])

                sock.outputStream.write(
                    byteArrayOf(
                        0x05, 0x01, 0x00, 0x01,
                        127, 0, 0, 1,
                        ((echoPort ushr 8) and 0xFF).toByte(), (echoPort and 0xFF).toByte()
                    )
                )
                sock.outputStream.flush()
                val rep = ByteArray(10)
                Socks5Codec.readExact(sock.inputStream, rep)
                assertEquals(Socks5Constants.REP_SUCCEEDED, rep[1])
            }
            assertEquals(2, registry.activeTcp)

            // Keep activeSock busy across the 500ms idle threshold while idleSock has zero I/O
            val ping = "keep-alive".toByteArray()
            val pong = ByteArray(ping.size)
            repeat(5) {
                Thread.sleep(200)
                activeSock.outputStream.write(ping)
                activeSock.outputStream.flush()
                Socks5Codec.readExact(activeSock.inputStream, pong)
                assertArrayEquals(ping, pong)
            }

            // idleSock must have been actively closed by the server; activeSock must remain alive
            assertEquals(1, registry.activeTcp)
            assertEquals(-1, idleSock.inputStream.read())
        } finally {
            runCatching { idleSock.close() }
            runCatching { activeSock.close() }
            server.stop()
            echoRunning.set(false)
            runCatching { echoServer.close() }
            synchronized(acceptedSockets) { acceptedSockets.forEach { runCatching { it.close() } } }
            echoThread.join(1000)
            scope.cancel()
        }
    }

    private fun performAuth(
        input: InputStream,
        output: OutputStream,
        user: String,
        pass: String,
        expectOk: Boolean
    ) {
        output.write(byteArrayOf(0x05, 0x01, 0x02))
        output.flush()
        val methodResp = ByteArray(2)
        Socks5Codec.readExact(input, methodResp)
        assertEquals(Socks5Constants.METHOD_USER_PASS, methodResp[1])

        val u = user.toByteArray()
        val p = pass.toByteArray()
        val authReq = ByteArrayOutputStream().apply {
            write(0x01)
            write(u.size)
            write(u)
            write(p.size)
            write(p)
        }.toByteArray()
        output.write(authReq)
        output.flush()

        val authResp = ByteArray(2)
        Socks5Codec.readExact(input, authResp)
        assertEquals(
            if (expectOk) Socks5Constants.AUTH_SUCCESS else Socks5Constants.AUTH_FAILURE,
            authResp[1]
        )
    }
}
