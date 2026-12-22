package dev.pvk.pixelvpnkit.proxy

import android.net.Network
import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.HandshakeUpstreamType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class HandshakeUpstreamConfig(
    val type: HandshakeUpstreamType = HandshakeUpstreamType.BUILTIN,
    val host: String = "",
    val port: Int = 1080,
    val username: String = "",
    val password: String = "",
    val builtinRegion: String = WssSocks5Client.DEFAULT_REGION_ID,
    val builtinHost: String = WssSocks5Client.DEFAULT_BUILTIN_HOST,
    val builtinPort: Int = WssSocks5Client.DEFAULT_BUILTIN_PORT,
    val wsPath: String = WssSocks5Client.DEFAULT_WS_PATH
) {
    fun isValid(): Boolean = when (type) {
        HandshakeUpstreamType.BUILTIN -> builtinHost.trim().isNotEmpty() && builtinPort in 1..65535
        HandshakeUpstreamType.SOCKS5 -> host.trim().isNotEmpty() && port in 1..65535
    }

    fun summary(): String = when (type) {
        HandshakeUpstreamType.BUILTIN -> "BUILTIN (region=${builtinRegion.ifBlank { WssSocks5Client.DEFAULT_REGION_ID }})"
        HandshakeUpstreamType.SOCKS5 -> "$type ${host.trim()}:$port"
    }
}

data class UpstreamTestResult(
    val ok: Boolean,
    val targetHost: String = "",
    val latencyMs: Long = -1,
    val error: String = ""
)

interface UnderlyingSocketBinder {
    fun resolve(host: String): List<InetAddress>
    fun bind(socket: Socket)
}

object DirectUnderlyingSocketBinder : UnderlyingSocketBinder {
    override fun resolve(host: String): List<InetAddress> = InetAddress.getAllByName(host).toList()
    override fun bind(socket: Socket) = Unit
}

class AndroidUnderlyingSocketBinder(
    private val networkProvider: () -> Network?
) : UnderlyingSocketBinder {
    private fun physicalNetwork() = networkProvider() ?: throw IOException("No physical network")

    override fun resolve(host: String): List<InetAddress> = physicalNetwork().getAllByName(host).toList()

    override fun bind(socket: Socket) {
        physicalNetwork().bindSocket(socket)
    }
}

/**
 * High-concurrency Java NIO single-Selector local 127.0.0.1 HTTP CONNECT / plain-HTTP split proxy:
 *
 * - Direct traffic (99.9%+ of device traffic): 100% non-blocking Java NIO single Selector loop
 *   with zero per-connection threads, scaling cleanly to 1,000-2,000+ concurrent tunnels.
 * - Matched Google VPN handshake & auth domains: handed off cleanly to a dedicated upstream pool
 *   and forwarded via configured BUILTIN (SOCKS5-over-WSS), custom SOCKS5 upstream bound to the
 *   physical non-VPN network.
 */
class HandshakeSplitProxyServer(
    private val listenPort: Int,
    private val upstreamConfigProvider: () -> HandshakeUpstreamConfig,
    private val underlyingBinder: UnderlyingSocketBinder,
    private val upstreamSslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
    private val onStatsChanged: ((activeRouted: Int, activeDirect: Int, totalRouted: Long, totalDirect: Long) -> Unit)? = null,
    private val maxActiveSessions: Int = DEFAULT_MAX_ACTIVE_SESSIONS,
    private val maxRoutedSessions: Int = 32
) {
    private val running = AtomicBoolean(false)

    @Volatile
    private var serverChannel: ServerSocketChannel? = null

    @Volatile
    private var selector: Selector? = null

    @Volatile
    private var selectorThread: Thread? = null

    @Volatile
    private var dnsExecutor: ExecutorService? = null

    @Volatile
    private var upstreamPool: ExecutorService? = null

    private val pendingTasks = ConcurrentLinkedQueue<Runnable>()
    private val nioSessions: MutableSet<NioHttpProxySession> = Collections.newSetFromMap(IdentityHashMap())
    private val pendingUpstreamHandoffs = ArrayList<UpstreamHandoff>()
    private class RoutedSession(val client: SocketChannel) {
        val activity = AtomicLong(System.nanoTime())
        @Volatile var upstream: Socket? = null

        fun close() {
            runCatching { client.close() }
            runCatching { upstream?.close() }
        }
    }

    private val routedSessions: MutableSet<RoutedSession> = ConcurrentHashMap.newKeySet()
    private val activeRouted = AtomicInteger(0)
    private val activeDirect = AtomicInteger(0)
    private val routedCount = AtomicLong(0)
    private val directCount = AtomicLong(0)

    val activeRoutedCount: Int
        get() = activeRouted.get().coerceAtLeast(0)

    val activeDirectCount: Int
        get() = activeDirect.get().coerceAtLeast(0)

    val activeConnectionCount: Int
        get() = activeRoutedCount + activeDirectCount

    val isRunning: Boolean
        get() = running.get() && serverChannel?.isOpen == true

    val boundPort: Int
        get() = serverChannel?.socket()?.localPort ?: -1

    fun start() {
        if (!running.compareAndSet(false, true)) return

        val sel = Selector.open()
        val ssc = ServerSocketChannel.open()
        try {
            ssc.configureBlocking(false)
            ssc.socket().reuseAddress = true
            ssc.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), listenPort), LISTEN_BACKLOG)
            ssc.register(sel, SelectionKey.OP_ACCEPT)
        } catch (e: Exception) {
            running.set(false)
            runCatching { ssc.close() }
            runCatching { sel.close() }
            throw e
        }

        val dnsIdx = AtomicInteger(1)
        val dnsExec = Executors.newFixedThreadPool(DNS_WORKER_THREADS) { r ->
            Thread(r, "pvk-hs-dns-${dnsIdx.getAndIncrement()}").apply { isDaemon = true }
        }
        val upIdx = AtomicInteger(1)
        val upExec = ThreadPoolExecutor(
            // Each admitted tunnel needs a blocking task in each direction.
            2 * maxRoutedSessions,
            2 * maxRoutedSessions,
            30L,
            TimeUnit.SECONDS,
            LinkedBlockingQueue(),
            { r ->
                Thread(r, "pvk-hs-up-${upIdx.getAndIncrement()}").apply { isDaemon = true }
            }
        ).apply { allowCoreThreadTimeOut(true) }

        selector = sel
        serverChannel = ssc
        dnsExecutor = dnsExec
        upstreamPool = upExec

        AppLog.i("HandshakeProxy", "Listening (NIO) on 127.0.0.1:${ssc.socket().localPort}")

        val t = Thread({ runSelectorLoop(sel, ssc) }, "pvk-hs-nio").apply {
            isDaemon = true
        }
        selectorThread = t
        t.start()
    }

    fun stop() {
        val wasRunning = running.getAndSet(false)
        if (!wasRunning && serverChannel == null && selector == null) return

        runCatching { serverChannel?.close() }
        serverChannel = null
        runCatching { selector?.wakeup() }

        routedSessions.forEach { it.close() }

        val t = selectorThread
        selectorThread = null
        if (t != null && Thread.currentThread() !== t) {
            runCatching { t.join(2_000L) }
        }
        runCatching { selector?.close() }
        selector = null

        runCatching { dnsExecutor?.shutdownNow() }
        dnsExecutor = null
        runCatching { upstreamPool?.shutdownNow() }
        upstreamPool = null
        activeRouted.set(0)
        activeDirect.set(0)
        notifyStatsChanged()
        AppLog.i("HandshakeProxy", "Stopped")
    }

    private fun notifyStatsChanged() {
        onStatsChanged?.invoke(
            activeRouted.get().coerceAtLeast(0),
            activeDirect.get().coerceAtLeast(0),
            routedCount.get(),
            directCount.get()
        )
    }

    internal fun postToSelector(task: () -> Unit) {
        pendingTasks.offer(Runnable(task))
        runCatching { selector?.wakeup() }
    }

    internal fun onDirectSessionStarted() {
        activeDirect.incrementAndGet()
        directCount.incrementAndGet()
        notifyStatsChanged()
    }

    internal fun onNioSessionRemoved(session: NioHttpProxySession, countedAsDirect: Boolean) {
        val removed = nioSessions.remove(session)
        if (removed && countedAsDirect) {
            activeDirect.decrementAndGet()
            notifyStatsChanged()
        }
    }

    internal fun queueUpstreamHandoffOnSelector(handoff: UpstreamHandoff): Boolean {
        // Only the selector admits new tunnels. Reserve capacity before replying 200.
        if (activeRouted.get() >= maxRoutedSessions) return false
        activeRouted.incrementAndGet()
        pendingUpstreamHandoffs.add(handoff)
        return true
    }

    internal fun resolveDirectAsync(
        host: String,
        onResultOnSelector: (InetAddress?, Throwable?) -> Unit
    ) {
        val pool = dnsExecutor
        if (pool == null || pool.isShutdown || !running.get()) {
            postToSelector { onResultOnSelector(null, IllegalStateException("Handshake proxy stopping")) }
            return
        }
        try {
            pool.execute {
                try {
                    val ip = InetAddress.getAllByName(host).firstOrNull()
                    postToSelector { onResultOnSelector(ip, null) }
                } catch (e: Throwable) {
                    postToSelector { onResultOnSelector(null, e) }
                }
            }
        } catch (e: Exception) {
            postToSelector { onResultOnSelector(null, e) }
        }
    }

    internal fun isSelfLoop(host: String, port: Int): Boolean {
        val listen = boundPort
        if (listen <= 0 || port != listen) return false
        val h = host.trim().lowercase().removePrefix("[").removeSuffix("]").trimEnd('.')
        return h == "127.0.0.1" || h == "localhost" || h == "::1"
    }

    private fun runSelectorLoop(sel: Selector, ssc: ServerSocketChannel) {
        val scratch = ByteBuffer.allocateDirect(RELAY_SCRATCH_SIZE)
        var lastSweepMs = System.currentTimeMillis()

        try {
            while (running.get() && sel.isOpen) {
                drainPendingTasks()
                if (!running.get()) break

                if (sel.selectedKeys().isEmpty()) {
                    sel.select(SELECT_TIMEOUT_MS)
                }

                drainPendingTasks()
                if (!running.get()) break

                val selectedKeys = sel.selectedKeys()
                if (selectedKeys.isNotEmpty()) {
                    val iter = selectedKeys.iterator()
                    while (iter.hasNext()) {
                        val key = iter.next()
                        iter.remove()
                        if (!key.isValid) continue
                        try {
                            if (key.isAcceptable) {
                                acceptPendingClients(sel, ssc)
                            } else {
                                val handler = key.attachment() as? HttpNioChannelHandler ?: continue
                                if (key.isValid && key.isConnectable) {
                                    handler.onConnectable(key)
                                }
                                if (key.isValid && key.isReadable) {
                                    handler.onReadable(key, scratch)
                                }
                                if (key.isValid && key.isWritable) {
                                    handler.onWritable(key)
                                }
                            }
                        } catch (_: Exception) {
                            runCatching { key.cancel() }
                            runCatching { key.channel().close() }
                        }
                    }
                }

                if (pendingUpstreamHandoffs.isNotEmpty()) {
                    dispatchUpstreamHandoffs(sel)
                }

                val now = System.currentTimeMillis()
                if (now - lastSweepMs >= SWEEP_INTERVAL_MS) {
                    lastSweepMs = now
                    sweepTimeouts(now)
                }
            }
        } catch (e: Exception) {
            if (running.get()) {
                AppLog.e("HandshakeProxy", "NIO loop terminated unexpectedly", e)
            }
        } finally {
            for (session in nioSessions.toList()) {
                runCatching { session.closeOnSelector() }
            }
            nioSessions.clear()
            for (h in pendingUpstreamHandoffs) {
                runCatching { h.clientChannel.close() }
            }
            pendingUpstreamHandoffs.clear()
            runCatching { ssc.close() }
        }
    }

    private fun drainPendingTasks() {
        while (true) {
            val task = pendingTasks.poll() ?: break
            runCatching { task.run() }
        }
    }

    private fun acceptPendingClients(sel: Selector, ssc: ServerSocketChannel) {
        while (running.get() && ssc.isOpen) {
            val ch = try {
                ssc.accept()
            } catch (_: IOException) {
                break
            } ?: break

            if (nioSessions.size >= maxActiveSessions) {
                runCatching { ch.close() }
                continue
            }

            val session = NioHttpProxySession(this, sel, ch)
            nioSessions.add(session)
            if (!session.startOnSelector()) {
                nioSessions.remove(session)
            }
        }
    }

    private fun dispatchUpstreamHandoffs(sel: Selector) {
        // Flush cancelled SelectionKeys from the selector before switching channels back to blocking mode
        runCatching { sel.selectNow() }
        val pool = upstreamPool
        val batch = pendingUpstreamHandoffs.toList()
        pendingUpstreamHandoffs.clear()
        for (handoff in batch) {
            if (!running.get() || pool == null || pool.isShutdown) {
                activeRouted.decrementAndGet()
                runCatching { handoff.clientChannel.close() }
                continue
            }
            try {
                handoff.clientChannel.configureBlocking(true)
                pool.execute { handleUpstreamHandoff(handoff) }
            } catch (e: Exception) {
                activeRouted.decrementAndGet()
                AppLog.d("HandshakeProxy", "Upstream handoff failed: ${e.message}")
                runCatching { handoff.clientChannel.close() }
            }
        }
    }

    private fun sweepTimeouts(nowMs: Long) {
        val nowNanos = System.nanoTime()
        for (session in routedSessions) {
            if (nowNanos - session.activity.get() >= ROUTED_IDLE_NANOS) session.close()
        }
        for (session in nioSessions.toList()) {
            session.checkTimeout(nowMs)
        }
    }

    private fun handleUpstreamHandoff(handoff: UpstreamHandoff) {
        val clientCh = handoff.clientChannel
        val session = RoutedSession(clientCh)
        routedSessions.add(session)
        try {
            if (!running.get()) return
            notifyStatsChanged()
            runCatching { clientCh.socket().tcpNoDelay = true }
            runCatching { clientCh.socket().soTimeout = 0 }

            val cfg = upstreamConfigProvider()
            if (!cfg.isValid()) {
                throw IOException("Handshake upstream proxy is not configured")
            }
            routedCount.incrementAndGet()
            notifyStatsChanged()
            AppLog.d("HandshakeProxy", "UPSTREAM(${cfg.type}) -> ${handoff.host}:${handoff.port}")

            val upstream = dialViaUpstream(cfg, handoff.host, handoff.port, underlyingBinder, upstreamSslFactory)
            session.upstream = upstream
            if (!running.get() || !clientCh.isOpen) return
            upstream.soTimeout = 0

            if (handoff.isConnect) {
                writeAllToChannel(clientCh, "HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII))
                if (handoff.pipelinedClientData != null && handoff.pipelinedClientData.isNotEmpty()) {
                    upstream.getOutputStream().write(handoff.pipelinedClientData)
                    upstream.getOutputStream().flush()
                }
            } else {
                val upOut = upstream.getOutputStream()
                handoff.rewrittenPlainHeader?.let { upOut.write(it) }
                if (handoff.pipelinedClientData != null && handoff.pipelinedClientData.isNotEmpty()) {
                    upOut.write(handoff.pipelinedClientData)
                }
                upOut.flush()
            }

            relayUpstreamBlocking(clientCh, upstream, session.activity)
        } catch (e: Exception) {
            AppLog.d("HandshakeProxy", "Request failed: ${e.javaClass.simpleName}: ${e.message}")
            runCatching {
                val resp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .toByteArray(Charsets.US_ASCII)
                writeAllToChannel(clientCh, resp)
            }
        } finally {
            session.close()
            routedSessions.remove(session)
            activeRouted.decrementAndGet()
            notifyStatsChanged()
        }
    }

    private fun writeAllToChannel(ch: SocketChannel, bytes: ByteArray, len: Int = bytes.size) {
        val buf = ByteBuffer.wrap(bytes, 0, len)
        while (buf.hasRemaining()) {
            ch.write(buf)
        }
    }

    private fun relayUpstreamBlocking(clientCh: SocketChannel, upstream: Socket, activity: AtomicLong) {
        val pool = upstreamPool
        val downFuture = pool?.submit {
            pumpStreamToChannel(upstream.getInputStream(), clientCh, activity)
        }
        try {
            pumpChannelToStream(clientCh, upstream, activity)
        } finally {
            runCatching { downFuture?.get(5, TimeUnit.SECONDS) }
        }
    }

    private fun pumpChannelToStream(src: SocketChannel, dst: Socket, activity: AtomicLong) {
        val buf = ByteBuffer.allocate(16 * 1024)
        try {
            val output = dst.getOutputStream()
            while (true) {
                buf.clear()
                val n = src.read(buf)
                if (n <= 0) break
                activity.set(System.nanoTime())
                output.write(buf.array(), 0, n)
                output.flush()
            }
        } catch (_: Exception) {
            // Connection closed or reset
        } finally {
            if (dst !is SSLSocket) {
                runCatching { dst.shutdownOutput() }
            }
        }
    }

    private fun pumpStreamToChannel(src: InputStream, dst: SocketChannel, activity: AtomicLong) {
        val buf = ByteArray(16 * 1024)
        try {
            while (true) {
                val n = src.read(buf)
                if (n <= 0) break
                activity.set(System.nanoTime())
                writeAllToChannel(dst, buf, n)
            }
        } catch (_: Exception) {
            // Connection closed or reset
        } finally {
            runCatching { dst.shutdownOutput() }
        }
    }

    companion object {
        private const val LISTEN_BACKLOG = 512
        private const val DEFAULT_MAX_ACTIVE_SESSIONS = 2048
        private const val DNS_WORKER_THREADS = 8
        private val ROUTED_IDLE_NANOS = TimeUnit.MINUTES.toNanos(5)
        private const val RELAY_SCRATCH_SIZE = 64 * 1024
        private const val SELECT_TIMEOUT_MS = 500L
        private const val SWEEP_INTERVAL_MS = 5_000L
        private const val CONNECT_TIMEOUT_MS = 10_000
        internal const val MAX_HEADER_BYTES = 16 * 1024

        val HANDSHAKE_EXACT_HOSTS: Set<String> = setOf(
            "phosphor-pa.googleapis.com",
            "beryllium-pa.googleapis.com",
            "play.googleapis.com",
            "oauth2.googleapis.com"
        )

        val HANDSHAKE_SUFFIXES: Set<String> = setOf(
            "cupronickel.goog",
            "g-tun.com"
        )

        fun shouldRouteViaUpstream(host: String): Boolean {
            val normalized = host.trim().lowercase().removePrefix("[").removeSuffix("]").trimEnd('.')
            if (normalized.isEmpty()) return false
            if (normalized in HANDSHAKE_EXACT_HOSTS) return true
            return HANDSHAKE_SUFFIXES.any { suffix ->
                normalized == suffix || normalized.endsWith(".$suffix")
            }
        }

        internal fun parseAuthority(authority: String, defaultPort: Int): Pair<String, Int> {
            val trimmed = authority.trim()
            if (trimmed.startsWith("[")) {
                val close = trimmed.indexOf(']')
                if (close < 0) return "" to -1
                val host = trimmed.substring(1, close)
                val rest = trimmed.substring(close + 1)
                val port = if (rest.startsWith(":")) rest.substring(1).toIntOrNull() ?: -1 else defaultPort
                return host to port
            }
            val colon = trimmed.lastIndexOf(':')
            return if (colon > 0) {
                val host = trimmed.substring(0, colon)
                val port = trimmed.substring(colon + 1).toIntOrNull() ?: -1
                host to port
            } else {
                trimmed to defaultPort
            }
        }

        internal fun parsePlainHttpTarget(target: String, headerLines: List<String>): Triple<String, Int, String>? {
            if (target.startsWith("http://", ignoreCase = true) || target.startsWith("https://", ignoreCase = true)) {
                val uri = runCatching { URI(target) }.getOrNull() ?: return null
                val host = uri.host ?: return null
                val defaultPort = if (uri.scheme.equals("https", ignoreCase = true)) 443 else 80
                val port = if (uri.port > 0) uri.port else defaultPort
                val rawPath = uri.rawPath.orEmpty().ifEmpty { "/" }
                val originPath = if (uri.rawQuery != null) "$rawPath?${uri.rawQuery}" else rawPath
                return Triple(host, port, originPath)
            }
            val hostHeader = headerLines.drop(1)
                .firstOrNull { it.startsWith("Host:", ignoreCase = true) }
                ?.substringAfter(':')
                ?.trim()
                ?: return null
            val (host, port) = parseAuthority(hostHeader, 80)
            if (host.isEmpty() || port !in 1..65535) return null
            val path = if (target.startsWith("/")) target else "/$target"
            return Triple(host, port, path)
        }

        internal fun rewritePlainHttpRequest(
            method: String,
            originPath: String,
            httpVer: String,
            host: String,
            port: Int,
            originalLines: List<String>
        ): ByteArray {
            val sb = StringBuilder()
            sb.append(method).append(' ').append(originPath).append(' ').append(httpVer).append("\r\n")
            var hasHost = false
            for (line in originalLines.drop(1)) {
                if (line.isEmpty()) continue
                val lower = line.lowercase()
                if (lower.startsWith("proxy-connection:") ||
                    lower.startsWith("proxy-authorization:") ||
                    lower.startsWith("connection:")
                ) {
                    continue
                }
                if (lower.startsWith("host:")) {
                    hasHost = true
                }
                sb.append(line).append("\r\n")
            }
            if (!hasHost) {
                val hostVal = if (port == 80) host else "$host:$port"
                sb.append("Host: ").append(hostVal).append("\r\n")
            }
            sb.append("Connection: close\r\n\r\n")
            return sb.toString().toByteArray(Charsets.ISO_8859_1)
        }

        internal fun readHttpHeaderBlock(input: InputStream): ByteArray? {
            val out = ByteArrayOutputStream(512)
            var state = 0
            while (out.size() < MAX_HEADER_BYTES) {
                val b = input.read()
                if (b == -1) return null
                out.write(b)
                state = when (state) {
                    0 -> if (b == '\r'.code) 1 else 0
                    1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                    2 -> if (b == '\r'.code) 3 else 0
                    3 -> if (b == '\n'.code) return out.toByteArray() else if (b == '\r'.code) 1 else 0
                    else -> 0
                }
            }
            throw IOException("HTTP header block too large")
        }

        internal fun isIpLiteral(host: String): Boolean {
            val h = host.trim()
            if (h.contains(':')) return true
            val parts = h.split('.')
            return parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }
        }

        fun dialViaUpstream(
            cfg: HandshakeUpstreamConfig,
            targetHost: String,
            targetPort: Int,
            underlyingBinder: UnderlyingSocketBinder,
            upstreamSslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        ): Socket {
            return when (cfg.type) {
                HandshakeUpstreamType.BUILTIN -> WssSocks5Client.dialSocks5OverWss(
                    host = cfg.builtinHost.trim().ifEmpty { WssSocks5Client.DEFAULT_BUILTIN_HOST },
                    port = if (cfg.builtinPort in 1..65535) cfg.builtinPort else WssSocks5Client.DEFAULT_BUILTIN_PORT,
                    path = cfg.wsPath,
                    regionId = cfg.builtinRegion.ifBlank { WssSocks5Client.DEFAULT_REGION_ID },
                    targetHost = targetHost,
                    targetPort = targetPort,
                    underlyingBinder = underlyingBinder,
                    sslFactory = upstreamSslFactory
                )
                HandshakeUpstreamType.SOCKS5 -> dialViaSocks5(cfg, targetHost, targetPort, underlyingBinder)
            }
        }

        private fun openPhysicalTcpSocket(
            host: String,
            port: Int,
            underlyingBinder: UnderlyingSocketBinder
        ): Socket {
            val addr = if (isIpLiteral(host)) {
                InetAddress.getByName(host)
            } else {
                underlyingBinder.resolve(host).firstOrNull()
                    ?: throw IOException("Unable to resolve upstream host $host")
            }
            val sock = Socket(Proxy.NO_PROXY)
            try {
                sock.tcpNoDelay = true
                sock.soTimeout = CONNECT_TIMEOUT_MS
                underlyingBinder.bind(sock)
                sock.connect(InetSocketAddress(addr, port), CONNECT_TIMEOUT_MS)
                return sock
            } catch (e: Exception) {
                runCatching { sock.close() }
                throw e
            }
        }

        private fun dialViaSocks5(
            cfg: HandshakeUpstreamConfig,
            targetHost: String,
            targetPort: Int,
            underlyingBinder: UnderlyingSocketBinder
        ): Socket {
            val sock = openPhysicalTcpSocket(cfg.host.trim(), cfg.port, underlyingBinder)
            return Socks5UpstreamClient.connect(sock, targetHost, targetPort, cfg.username, cfg.password)
        }

        const val TEST_TARGET_HOST = "phosphor-pa.googleapis.com"
        const val TEST_TARGET_PORT = 443

        /**
         * Verifies end-to-end connectivity to the target Google VPN handshake domain
         * (phosphor-pa.googleapis.com:443) via TLS handshake through the configured upstream,
         * without querying or exposing any exit IP.
         */
        suspend fun testUpstream(
            cfg: HandshakeUpstreamConfig,
            underlyingBinder: UnderlyingSocketBinder,
            upstreamSslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        ): UpstreamTestResult = withContext(Dispatchers.IO) {
            if (!cfg.isValid()) {
                return@withContext UpstreamTestResult(ok = false, targetHost = TEST_TARGET_HOST, error = "Invalid host or port")
            }
            val start = System.currentTimeMillis()
            var tunneled: Socket? = null
            var targetSsl: SSLSocket? = null
            try {
                tunneled = dialViaUpstream(cfg, TEST_TARGET_HOST, TEST_TARGET_PORT, underlyingBinder, upstreamSslFactory)
                tunneled.soTimeout = CONNECT_TIMEOUT_MS
                val defaultSsl = SSLSocketFactory.getDefault() as SSLSocketFactory
                targetSsl = defaultSsl.createSocket(tunneled, TEST_TARGET_HOST, TEST_TARGET_PORT, true) as SSLSocket
                targetSsl.soTimeout = CONNECT_TIMEOUT_MS
                run {
                    val params = targetSsl.sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    params.serverNames = listOf(SNIHostName(TEST_TARGET_HOST))
                    targetSsl.sslParameters = params
                }
                targetSsl.startHandshake()

                val req = "HEAD / HTTP/1.1\r\n" +
                    "Host: $TEST_TARGET_HOST\r\n" +
                    "User-Agent: PixelVpnKit/0.1\r\n" +
                    "Connection: close\r\n\r\n"
                targetSsl.outputStream.write(req.toByteArray(Charsets.US_ASCII))
                targetSsl.outputStream.flush()

                val headerBytes = readHttpHeaderBlock(targetSsl.inputStream)
                    ?: throw EOFException("Empty HTTP response from $TEST_TARGET_HOST")
                val statusLine = String(headerBytes, Charsets.ISO_8859_1).lineSequence().firstOrNull().orEmpty()
                val latency = System.currentTimeMillis() - start
                val validHttp = statusLine.startsWith("HTTP/")
                UpstreamTestResult(
                    ok = validHttp,
                    targetHost = TEST_TARGET_HOST,
                    latencyMs = latency,
                    error = if (validHttp) "" else "Unexpected response: $statusLine"
                )
            } catch (e: Exception) {
                UpstreamTestResult(
                    ok = false,
                    targetHost = TEST_TARGET_HOST,
                    latencyMs = System.currentTimeMillis() - start,
                    error = "${e.javaClass.simpleName}: ${e.message}"
                )
            } finally {
                runCatching { targetSsl?.close() }
                runCatching { tunneled?.close() }
            }
        }
    }
}
