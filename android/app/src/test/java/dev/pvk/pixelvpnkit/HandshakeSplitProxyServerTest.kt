package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.data.HandshakeUpstreamType
import dev.pvk.pixelvpnkit.proxy.DirectUnderlyingSocketBinder
import dev.pvk.pixelvpnkit.proxy.HandshakeSplitProxyServer
import dev.pvk.pixelvpnkit.proxy.HandshakeUpstreamConfig
import dev.pvk.pixelvpnkit.proxy.WssSocks5Client
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import java.security.KeyStore
import java.security.cert.X509Certificate

class HandshakeSplitProxyServerTest {

    @Test
    fun domainMatchingRoutesOnlyGoogleVpnHandshakeHosts() {
        assertTrue(HandshakeSplitProxyServer.shouldRouteViaUpstream("phosphor-pa.googleapis.com"))
        assertTrue(HandshakeSplitProxyServer.shouldRouteViaUpstream("BERYLLIUM-PA.GOOGLEAPIS.COM."))
        assertTrue(HandshakeSplitProxyServer.shouldRouteViaUpstream("play.googleapis.com"))
        assertTrue(HandshakeSplitProxyServer.shouldRouteViaUpstream("oauth2.googleapis.com"))
        assertTrue(HandshakeSplitProxyServer.shouldRouteViaUpstream("na.prober.cloud.cupronickel.goog"))
        assertTrue(HandshakeSplitProxyServer.shouldRouteViaUpstream("sfo1.oasis-prod.g-tun.com"))

        assertFalse(HandshakeSplitProxyServer.shouldRouteViaUpstream("play-fe.googleapis.com"))
        assertFalse(HandshakeSplitProxyServer.shouldRouteViaUpstream("fcmregistrations.googleapis.com"))
        assertFalse(HandshakeSplitProxyServer.shouldRouteViaUpstream("www.example.com"))
        assertFalse(HandshakeSplitProxyServer.shouldRouteViaUpstream("connectivitycheck.gstatic.com"))
        assertFalse(HandshakeSplitProxyServer.shouldRouteViaUpstream("notcupronickel.goog"))
        assertFalse(HandshakeSplitProxyServer.shouldRouteViaUpstream("notg-tun.com"))
        assertFalse(HandshakeSplitProxyServer.shouldRouteViaUpstream("127.0.0.1"))
    }

    @Test
    fun missingPhysicalNetworkRejectsUpstream() {
        val binder = dev.pvk.pixelvpnkit.proxy.AndroidUnderlyingSocketBinder { null }
        assertTrue(runCatching { binder.resolve("localhost") }.isFailure)
        Socket().use { sock -> assertTrue(runCatching { binder.bind(sock) }.isFailure) }
    }

    @Test
    fun connectRoutesMatchedDomainThroughAuthenticatedSocks5AndDirectsOthers() {
        val socksHits = AtomicInteger(0)
        val seenSocksDomain = AtomicReference("")
        val seenSocksUser = AtomicReference("")

        // 1. Mock authenticated SOCKS5 upstream that echoes "VIA_SOCKS5:<domain>:<payload>"
        val mockSocks = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val socksThread = Thread {
            try {
                while (!mockSocks.isClosed) {
                    val s = mockSocks.accept()
                    socksHits.incrementAndGet()
                    Thread {
                        s.use { sock ->
                            val inp = sock.getInputStream()
                            val out = sock.getOutputStream()
                            val ver = inp.read()
                            val nMethods = inp.read()
                            val methods = ByteArray(nMethods)
                            inp.read(methods)
                            assertEquals(5, ver)
                            // Select username/password auth (0x02)
                            out.write(byteArrayOf(0x05, 0x02))
                            out.flush()

                            val authVer = inp.read()
                            assertEquals(1, authVer)
                            val uLen = inp.read()
                            val uBytes = ByteArray(uLen).also { inp.read(it) }
                            val pLen = inp.read()
                            val pBytes = ByteArray(pLen).also { inp.read(it) }
                            seenSocksUser.set("${String(uBytes)}:${String(pBytes)}")
                            out.write(byteArrayOf(0x01, 0x00))
                            out.flush()

                            // Read CONNECT request (ATYP=0x03 domain)
                            val head = ByteArray(4).also { inp.read(it) }
                            assertEquals(0x05, head[0].toInt())
                            assertEquals(0x01, head[1].toInt())
                            assertEquals(0x03, head[3].toInt())
                            val dLen = inp.read()
                            val dBytes = ByteArray(dLen).also { inp.read(it) }
                            val portHi = inp.read()
                            val portLo = inp.read()
                            val port = (portHi shl 8) or portLo
                            val domain = String(dBytes)
                            seenSocksDomain.set("$domain:$port")

                            // Reply success
                            out.write(byteArrayOf(0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0))
                            out.flush()

                            val line = BufferedReader(InputStreamReader(inp)).readLine()
                            out.write("VIA_SOCKS5:$domain:$line\n".toByteArray())
                            out.flush()
                        }
                    }.start()
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; start() }

        // 2. Mock direct echo server on loopback
        val directEcho = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val echoThread = Thread {
            try {
                while (!directEcho.isClosed) {
                    val s = directEcho.accept()
                    Thread {
                        s.use { sock ->
                            val line = BufferedReader(InputStreamReader(sock.getInputStream())).readLine()
                            sock.getOutputStream().write("DIRECT:$line\n".toByteArray())
                            sock.getOutputStream().flush()
                        }
                    }.start()
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; start() }

        val routedCount = AtomicInteger(0)
        val directCount = AtomicInteger(0)
        val proxy = HandshakeSplitProxyServer(
            listenPort = 0,
            upstreamConfigProvider = {
                HandshakeUpstreamConfig(
                    type = HandshakeUpstreamType.SOCKS5,
                    host = "127.0.0.1",
                    port = mockSocks.localPort,
                    username = "u1",
                    password = "p1"
                )
            },
            underlyingBinder = DirectUnderlyingSocketBinder,
            onStatsChanged = { _, _, r, d ->
                routedCount.set(r.toInt())
                directCount.set(d.toInt())
            }
        )

        try {
            proxy.start()
            val port = proxy.boundPort
            assertTrue(port > 0)

            // Test A: Google VPN handshake domain -> must route through SOCKS5 upstream
            Socket("127.0.0.1", port).use { client ->
                client.soTimeout = 5000
                client.getOutputStream().write(
                    "CONNECT phosphor-pa.googleapis.com:443 HTTP/1.1\r\nHost: phosphor-pa.googleapis.com:443\r\n\r\n".toByteArray()
                )
                client.getOutputStream().flush()
                val reader = BufferedReader(InputStreamReader(client.getInputStream()))
                val status = reader.readLine()
                assertTrue("Expected 200 but got $status", status.contains("200"))
                assertEquals("", reader.readLine())

                client.getOutputStream().write("hello-vpn\n".toByteArray())
                client.getOutputStream().flush()
                assertEquals("VIA_SOCKS5:phosphor-pa.googleapis.com:hello-vpn", reader.readLine())
            }

            assertEquals(1, socksHits.get())
            assertEquals("u1:p1", seenSocksUser.get())
            assertEquals("phosphor-pa.googleapis.com:443", seenSocksDomain.get())
            assertEquals(1, routedCount.get())

            // Test B: Non-handshake host -> must go direct without touching SOCKS5
            Socket("127.0.0.1", port).use { client ->
                client.soTimeout = 5000
                client.getOutputStream().write(
                    "CONNECT 127.0.0.1:${directEcho.localPort} HTTP/1.1\r\nHost: 127.0.0.1:${directEcho.localPort}\r\n\r\n".toByteArray()
                )
                client.getOutputStream().flush()
                val reader = BufferedReader(InputStreamReader(client.getInputStream()))
                val status = reader.readLine()
                assertTrue("Expected 200 but got $status", status.contains("200"))
                assertEquals("", reader.readLine())

                client.getOutputStream().write("hello-direct\n".toByteArray())
                client.getOutputStream().flush()
                assertEquals("DIRECT:hello-direct", reader.readLine())
            }

            assertEquals(1, socksHits.get()) // still 1 — direct did not touch SOCKS5
            assertEquals(1, directCount.get())

            // Test C: Self-loop protection -> 403 Forbidden
            Socket("127.0.0.1", port).use { client ->
                client.soTimeout = 5000
                client.getOutputStream().write(
                    "CONNECT 127.0.0.1:$port HTTP/1.1\r\nHost: 127.0.0.1:$port\r\n\r\n".toByteArray()
                )
                client.getOutputStream().flush()
                val status = BufferedReader(InputStreamReader(client.getInputStream())).readLine()
                assertTrue("Expected 403 but got $status", status.contains("403"))
            }
        } finally {
            proxy.stop()
            runCatching { mockSocks.close() }
            runCatching { directEcho.close() }
            socksThread.interrupt()
            echoThread.interrupt()
        }
    }

    @Test
    fun parseRegionsJsonAndChunkedDecoderWork() {
        val sample = """{"default_region":"ca","ws_path":"/ws","regions":[
            {"id":"ca","name":"Canada","name_zh":"加拿大","available":true},
            {"id":"tw","name":"Taiwan","name_zh":"台湾","available":true},
            {"id":"jp","name":"Japan","name_zh":"日本","available":false}
        ]}"""
        val parsed = WssSocks5Client.parseRegionsJson(sample)
        assertTrue(parsed.ok)
        assertEquals("ca", parsed.defaultRegion)
        assertEquals(3, parsed.regions.size)
        assertEquals("tw", parsed.regions[1].id)
        assertEquals("台湾", parsed.regions[1].nameZh)
        assertFalse(parsed.regions[2].available)

        val chunked = "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".toByteArray()
        assertEquals("hello world", String(WssSocks5Client.decodeChunked(chunked)))
    }

    @Test
    fun connectRoutesMatchedDomainThroughBuiltinSocks5OverWss() {
        val (serverCtx, clientCtx) = createLoopbackTlsContexts()
        val seenPath = AtomicReference("")
        val seenDomain = AtomicReference("")

        val mockWss = serverCtx.serverSocketFactory.createServerSocket(
            0,
            16,
            InetAddress.getByName("127.0.0.1")
        ) as SSLServerSocket

        val wssThread = Thread {
            try {
                while (!mockWss.isClosed) {
                    val s = mockWss.accept()
                    Thread {
                        s.use { sock ->
                            val inp = sock.getInputStream()
                            val out = sock.getOutputStream()
                            val rawHeader = HandshakeSplitProxyServer.readHttpHeaderBlock(inp) ?: return@use
                            val lines = String(rawHeader, Charsets.ISO_8859_1).split("\r\n")
                            val path = lines.first().split(' ')[1]
                            seenPath.set(path)
                            val wsKey = lines.first { it.startsWith("Sec-WebSocket-Key:", ignoreCase = true) }
                                .substringAfter(':').trim()
                            val accept = Base64.getEncoder().encodeToString(
                                MessageDigest.getInstance("SHA-1")
                                    .digest((wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(Charsets.US_ASCII))
                            )
                            out.write(
                                ("HTTP/1.1 101 Switching Protocols\r\n" +
                                    "Upgrade: websocket\r\n" +
                                    "Connection: Upgrade\r\n" +
                                    "Sec-WebSocket-Accept: $accept\r\n\r\n").toByteArray(Charsets.US_ASCII)
                            )
                            out.flush()

                            fun readMaskedFrame(): ByteArray {
                                val b0 = inp.read()
                                val b1 = inp.read()
                                assertTrue(b0 >= 0 && (b1 and 0x80) != 0)
                                var len = b1 and 0x7F
                                if (len == 126) {
                                    len = ((inp.read() and 0xFF) shl 8) or (inp.read() and 0xFF)
                                }
                                val mask = ByteArray(4).also { m ->
                                    var off = 0
                                    while (off < 4) off += inp.read(m, off, 4 - off)
                                }
                                val data = ByteArray(len)
                                var off = 0
                                while (off < len) off += inp.read(data, off, len - off)
                                for (i in data.indices) data[i] = (data[i].toInt() xor mask[i % 4].toInt()).toByte()
                                return data
                            }

                            fun sendServerBinary(payload: ByteArray) {
                                out.write(byteArrayOf(0x82.toByte(), payload.size.toByte()))
                                out.write(payload)
                                out.flush()
                            }

                            // 1. SOCKS5 greeting
                            val greet = readMaskedFrame()
                            assertEquals(0x05, greet[0].toInt())
                            sendServerBinary(byteArrayOf(0x05, 0x00))

                            // 2. SOCKS5 CONNECT
                            val req = readMaskedFrame()
                            assertEquals(0x05, req[0].toInt())
                            assertEquals(0x01, req[1].toInt())
                            assertEquals(0x03, req[3].toInt())
                            val dLen = req[4].toInt() and 0xFF
                            val domain = String(req, 5, dLen, Charsets.US_ASCII)
                            val port = ((req[5 + dLen].toInt() and 0xFF) shl 8) or (req[6 + dLen].toInt() and 0xFF)
                            seenDomain.set("$domain:$port")
                            sendServerBinary(byteArrayOf(0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))

                            // 3. Echo payload over WS
                            val msg = String(readMaskedFrame(), Charsets.UTF_8)
                            sendServerBinary("VIA_WSS:$domain:$msg".toByteArray(Charsets.UTF_8))
                        }
                    }.start()
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; start() }

        val proxy = HandshakeSplitProxyServer(
            listenPort = 0,
            upstreamConfigProvider = {
                HandshakeUpstreamConfig(
                    type = HandshakeUpstreamType.BUILTIN,
                    host = "192.168.8.200", // stale custom SOCKS5 host must be ignored by BUILTIN
                    port = 10804,
                    builtinRegion = "tw",
                    builtinHost = "127.0.0.1",
                    builtinPort = mockWss.localPort
                )
            },
            underlyingBinder = DirectUnderlyingSocketBinder,
            upstreamSslFactory = clientCtx.socketFactory
        )

        try {
            proxy.start()
            Socket("127.0.0.1", proxy.boundPort).use { client ->
                client.soTimeout = 5000
                client.getOutputStream().write(
                    "CONNECT phosphor-pa.googleapis.com:443 HTTP/1.1\r\nHost: phosphor-pa.googleapis.com:443\r\n\r\n".toByteArray()
                )
                client.getOutputStream().flush()
                val reader = BufferedReader(InputStreamReader(client.getInputStream()))
                assertTrue(reader.readLine().contains("200"))
                assertEquals("", reader.readLine())

                client.getOutputStream().write("hello-wss\n".toByteArray())
                client.getOutputStream().flush()
                assertEquals("VIA_WSS:phosphor-pa.googleapis.com:hello-wss", reader.readLine())
            }
            assertEquals("/ws?region=tw", seenPath.get())
            assertEquals("phosphor-pa.googleapis.com:443", seenDomain.get())
        } finally {
            proxy.stop()
            runCatching { mockWss.close() }
            wssThread.interrupt()
        }
    }

    @Test
    fun plainHttpPostWithPipelinedBodyRoutesDirectOverNio() {
        val seenBody = AtomicReference("")
        val seenPath = AtomicReference("")
        val httpServer = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val srvThread = Thread {
            try {
                while (!httpServer.isClosed) {
                    val s = httpServer.accept()
                    Thread {
                        s.use { sock ->
                            val inp = sock.getInputStream()
                            val headerBytes = HandshakeSplitProxyServer.readHttpHeaderBlock(inp) ?: return@use
                            val lines = String(headerBytes, Charsets.ISO_8859_1).split("\r\n")
                            seenPath.set(lines.first().split(' ')[1])
                            val contentLen = lines
                                .firstOrNull { it.startsWith("Content-Length:", ignoreCase = true) }
                                ?.substringAfter(':')?.trim()?.toIntOrNull() ?: 0
                            val body = ByteArray(contentLen)
                            var off = 0
                            while (off < contentLen) {
                                val n = inp.read(body, off, contentLen - off)
                                if (n < 0) break
                                off += n
                            }
                            val bodyStr = String(body, 0, off, Charsets.UTF_8)
                            seenBody.set(bodyStr)
                            val respBody = "OK:$bodyStr"
                            val resp = "HTTP/1.1 200 OK\r\nContent-Length: ${respBody.length}\r\nConnection: close\r\n\r\n$respBody"
                            sock.getOutputStream().write(resp.toByteArray(Charsets.UTF_8))
                            sock.getOutputStream().flush()
                        }
                    }.start()
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; start() }

        val proxy = HandshakeSplitProxyServer(
            listenPort = 0,
            upstreamConfigProvider = { HandshakeUpstreamConfig() },
            underlyingBinder = DirectUnderlyingSocketBinder
        )
        try {
            proxy.start()
            val payload = "{\"hello\":\"nio-pipelined\"}"
            Socket("127.0.0.1", proxy.boundPort).use { client ->
                client.soTimeout = 5000
                // Send headers + POST body in a single TCP write to verify pipelined data preservation
                val req = "POST http://127.0.0.1:${httpServer.localPort}/submit?a=1 HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:${httpServer.localPort}\r\n" +
                    "Proxy-Connection: keep-alive\r\n" +
                    "Content-Length: ${payload.length}\r\n\r\n" +
                    payload
                client.getOutputStream().write(req.toByteArray(Charsets.UTF_8))
                client.getOutputStream().flush()

                val allResp = client.getInputStream().readBytes().toString(Charsets.UTF_8)
                assertTrue("Unexpected response: $allResp", allResp.contains("200 OK"))
                assertTrue("Missing echoed body in: $allResp", allResp.endsWith("OK:$payload"))
            }
            assertEquals("/submit?a=1", seenPath.get())
            assertEquals(payload, seenBody.get())
        } finally {
            proxy.stop()
            runCatching { httpServer.close() }
            srvThread.interrupt()
        }
    }

    @Test
    fun highConcurrencyDirectConnectHolds250SimultaneousTunnelsOverNio() {
        // NIO mock echo server so the test server itself never spawns 250 threads either
        val echoSelector = java.nio.channels.Selector.open()
        val echoServer = java.nio.channels.ServerSocketChannel.open().apply {
            configureBlocking(false)
            socket().reuseAddress = true
            bind(java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 512)
            register(echoSelector, java.nio.channels.SelectionKey.OP_ACCEPT)
        }
        val echoPort = echoServer.socket().localPort
        val echoRunning = java.util.concurrent.atomic.AtomicBoolean(true)
        val echoThread = Thread {
            val buf = java.nio.ByteBuffer.allocate(256)
            try {
                while (echoRunning.get() && echoSelector.isOpen) {
                    echoSelector.select(100)
                    val it = echoSelector.selectedKeys().iterator()
                    while (it.hasNext()) {
                        val key = it.next()
                        it.remove()
                        if (!key.isValid) continue
                        if (key.isAcceptable) {
                            while (true) {
                                val ch = echoServer.accept() ?: break
                                ch.configureBlocking(false)
                                ch.register(echoSelector, java.nio.channels.SelectionKey.OP_READ)
                            }
                        } else if (key.isReadable) {
                            val ch = key.channel() as java.nio.channels.SocketChannel
                            buf.clear()
                            val n = try { ch.read(buf) } catch (_: Exception) { -1 }
                            if (n < 0) {
                                key.cancel()
                                runCatching { ch.close() }
                            } else if (n > 0) {
                                buf.flip()
                                while (buf.hasRemaining()) ch.write(buf)
                            }
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }.apply { isDaemon = true; start() }

        val proxy = HandshakeSplitProxyServer(
            listenPort = 0,
            upstreamConfigProvider = { HandshakeUpstreamConfig() },
            underlyingBinder = DirectUnderlyingSocketBinder,
            maxActiveSessions = 2048
        )

        val concurrency = 250
        val successCount = AtomicInteger(0)
        val workers = java.util.concurrent.Executors.newFixedThreadPool(32)

        try {
            proxy.start()
            val proxyPort = proxy.boundPort
            val openTunnels = java.util.Collections.synchronizedList(
                ArrayList<Triple<Int, Socket, BufferedReader>>(concurrency)
            )

            // Phase 1: Establish all 250 CONNECT tunnels and keep ALL 250 open simultaneously
            val establishFutures = (0 until concurrency).map { idx ->
                workers.submit {
                    val s = Socket("127.0.0.1", proxyPort)
                    s.soTimeout = 10_000
                    val out = s.getOutputStream()
                    val reader = BufferedReader(InputStreamReader(s.getInputStream()))
                    out.write("CONNECT 127.0.0.1:$echoPort HTTP/1.1\r\nHost: 127.0.0.1:$echoPort\r\n\r\n".toByteArray())
                    out.flush()
                    val status = reader.readLine()
                    assertTrue("Tunnel $idx failed: $status", status != null && status.contains("200"))
                    assertEquals("", reader.readLine())
                    openTunnels.add(Triple(idx, s, reader))
                }
            }
            establishFutures.forEach { it.get(20, java.util.concurrent.TimeUnit.SECONDS) }
            assertEquals(concurrency, openTunnels.size)
            assertEquals(0, proxy.activeRoutedCount)
            assertEquals(concurrency, proxy.activeDirectCount)
            assertEquals(concurrency, proxy.activeConnectionCount)

            // Phase 2: While all 250 tunnels are held open simultaneously, exchange payloads across all 250
            val relayFutures = openTunnels.map { (idx, s, reader) ->
                workers.submit {
                    val msg = "ping-$idx"
                    s.getOutputStream().write("$msg\n".toByteArray())
                    s.getOutputStream().flush()
                    assertEquals(msg, reader.readLine())
                    successCount.incrementAndGet()
                }
            }
            relayFutures.forEach { it.get(20, java.util.concurrent.TimeUnit.SECONDS) }
            openTunnels.forEach { (_, s, _) -> runCatching { s.close() } }
            assertEquals(concurrency, successCount.get())
            // Wait briefly for selector to process peer EOF and decrement active connections to 0
            val deadline = System.currentTimeMillis() + 5_000
            while (proxy.activeConnectionCount > 0 && System.currentTimeMillis() < deadline) {
                Thread.sleep(20)
            }
            assertEquals(0, proxy.activeConnectionCount)
        } finally {
            workers.shutdownNow()
            proxy.stop()
            echoRunning.set(false)
            runCatching { echoSelector.wakeup() }
            runCatching { echoServer.close() }
            runCatching { echoSelector.close() }
            echoThread.interrupt()
        }
    }

    private fun createLoopbackTlsContexts(): Pair<SSLContext, SSLContext> {
        val tempDir = Files.createTempDirectory("pvk-tls-test").toFile()
        val id = try {
            dev.pvk.pixelvpnkit.control.AdbIdentityStore.loadOrCreate(tempDir)
        } finally {
            tempDir.deleteRecursively()
        }

        val ks = KeyStore.getInstance(KeyStore.getDefaultType())
        ks.load(null, null)
        ks.setKeyEntry("server", id.privateKey, charArrayOf(), arrayOf(id.certificate))

        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        kmf.init(ks, charArrayOf())

        val serverCtx = SSLContext.getInstance("TLS")
        serverCtx.init(kmf.keyManagers, null, null)

        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        })
        val clientCtx = SSLContext.getInstance("TLS")
        clientCtx.init(null, trustAll, null)
        return serverCtx to clientCtx
    }
}
