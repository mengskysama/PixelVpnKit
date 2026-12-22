package dev.pvk.pixelvpnkit.socks5

import dev.pvk.pixelvpnkit.vpn.HostResolver
import dev.pvk.pixelvpnkit.vpn.OutboundSocketBinder
import dev.pvk.pixelvpnkit.vpn.VpnOutboundGate
import java.io.IOException
import java.net.ConnectException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean

internal interface NioChannelHandler {
    fun onReadable(key: SelectionKey, scratch: ByteBuffer) {}
    fun onWritable(key: SelectionKey) {}
    fun onConnectable(key: SelectionKey) {}
}

/**
 * Fully non-blocking Java NIO SOCKS5 TCP client session (handshake + CONNECT relay).
 * Uses zero threads per connection; runs completely on the Socks5Server Selector loop,
 * offloading only uncached domain DNS lookups to a bounded DNS pool.
 */
internal class NioTcpSession(
    private val server: Socks5Server,
    private val worker: Socks5Server.NioWorker,
    private val config: Socks5ServerConfig,
    private val vpnGate: VpnOutboundGate,
    private val registry: SessionRegistry,
    val clientChannel: SocketChannel
) {
    private val selector: Selector get() = worker.selector
    private enum class Phase {
        GREETING,
        AUTH,
        REQUEST,
        RESOLVING_DNS,
        CONNECTING,
        RELAYING,
        CLOSING,
        CLOSED
    }

    private var phase: Phase = Phase.GREETING
    private val createdAtMs: Long = System.currentTimeMillis()
    private var connectStartedAtMs: Long = 0L
    private var halfClosedAtMs: Long = 0L
    private var lastActivityMs: Long = createdAtMs

    private var handshakeBuf: ByteBuffer? = ByteBuffer.allocate(512)
    private var pipelinedClientData: ByteBuffer? = null
    private var clientKey: SelectionKey? = null
    @Volatile private var outboundChannel: SocketChannel? = null
    private var outboundKey: SelectionKey? = null

    private var activeBinder: OutboundSocketBinder? = null
    private var generation = -1L
    private var destPort: Int = 0

    // Pending buffers allocated lazily ONLY under TCP backpressure or partial reply writes
    private var c2sPending: ByteBuffer? = null
    private var s2cPending: ByteBuffer? = null
    private var clientEof: Boolean = false
    private var outboundEof: Boolean = false
    private var closeAfterClientFlush: Boolean = false
    private var handedOffToUdp: Boolean = false

    private var trackedSession: TrackedSession? = null
    private val closedFlag = AtomicBoolean(false)

    val isClosed: Boolean get() = closedFlag.get()

    private val clientHandler = object : NioChannelHandler {
        override fun onReadable(key: SelectionKey, scratch: ByteBuffer) {
            handleClientReadable(scratch)
        }

        override fun onWritable(key: SelectionKey) {
            handleClientWritable()
        }
    }

    private val outboundHandler = object : NioChannelHandler {
        override fun onConnectable(key: SelectionKey) {
            handleOutboundConnectable()
        }

        override fun onReadable(key: SelectionKey, scratch: ByteBuffer) {
            handleOutboundReadable(scratch)
        }

        override fun onWritable(key: SelectionKey) {
            handleOutboundWritable()
        }
    }

    fun startOnSelector() {
        if (isClosed) return
        try {
            clientChannel.configureBlocking(false)
            runCatching { clientChannel.socket().tcpNoDelay = true }
            clientKey = clientChannel.register(selector, SelectionKey.OP_READ, clientHandler)
        } catch (_: Exception) {
            closeOnSelector()
        }
    }

    fun checkTimeout(nowMs: Long) {
        if (isClosed || handedOffToUdp) return
        when (phase) {
            Phase.GREETING, Phase.AUTH, Phase.REQUEST, Phase.RESOLVING_DNS -> {
                if (nowMs - createdAtMs > HANDSHAKE_TIMEOUT_MS) {
                    closeOnSelector()
                }
            }
            Phase.CONNECTING -> {
                if (nowMs - connectStartedAtMs > OUTBOUND_CONNECT_TIMEOUT_MS) {
                    sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
                }
            }
            Phase.RELAYING -> {
                if (halfClosedAtMs > 0L && nowMs - halfClosedAtMs > HALF_CLOSE_TIMEOUT_MS) {
                    closeOnSelector()
                } else if (config.tcpIdleTimeoutMs > 0L && nowMs - lastActivityMs >= config.tcpIdleTimeoutMs) {
                    closeOnSelector()
                }
            }
            Phase.CLOSING -> {
                if (nowMs - lastActivityMs > 5_000L) {
                    closeOnSelector()
                }
            }
            Phase.CLOSED -> Unit
        }
    }

    /**
     * Thread-safe immediate kill-switch invoked from SessionRegistry.killAll() on VPN drop.
     * Closes underlying channels immediately and schedules selector cleanup.
     */
    fun forceCloseFromAnyThread() {
        if (closedFlag.compareAndSet(false, true)) {
            runCatching { clientChannel.close() }
            runCatching { outboundChannel?.close() }
            worker.postTask { cleanupOnSelector() }
        }
    }

    fun closeOnSelector() {
        closedFlag.set(true)
        cleanupOnSelector()
    }

    private fun cleanupOnSelector() {
        phase = Phase.CLOSED
        val ts = trackedSession
        trackedSession = null
        if (ts != null) {
            registry.unregister(ts)
        }
        runCatching { clientKey?.cancel() }
        runCatching { outboundKey?.cancel() }
        clientKey = null
        outboundKey = null
        if (!handedOffToUdp) {
            runCatching { clientChannel.close() }
        }
        runCatching { outboundChannel?.close() }
        outboundChannel = null
        handshakeBuf = null
        pipelinedClientData = null
        val c2s = c2sPending
        c2sPending = null
        worker.releaseDirectBuffer(c2s)
        val s2c = s2cPending
        s2cPending = null
        worker.releaseDirectBuffer(s2c)
        worker.onTcpSessionRemoved(this)
    }

    // ==================== Client Read / Handshake / Relay ====================

    private fun handleClientReadable(scratch: ByteBuffer) {
        if (isClosed) return
        when (phase) {
            Phase.RELAYING -> relayClientToOutbound(scratch)
            Phase.GREETING, Phase.AUTH, Phase.REQUEST -> {
                lastActivityMs = System.currentTimeMillis()
                readHandshakeBytes()
            }
            else -> updateInterest(clientKey, remove = SelectionKey.OP_READ)
        }
    }

    private fun readHandshakeBytes() {
        val buf = handshakeBuf ?: return
        val n = try {
            clientChannel.read(buf)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (n < 0) {
            closeOnSelector()
            return
        }
        if (n == 0) return

        buf.flip()
        try {
            processHandshakeBuffer(buf)
        } finally {
            if (!isClosed && !handedOffToUdp && handshakeBuf != null) {
                buf.compact()
                if (!buf.hasRemaining() && phase in setOf(Phase.GREETING, Phase.AUTH, Phase.REQUEST)) {
                    // Malformed / oversized handshake packet
                    closeOnSelector()
                }
            }
        }
    }

    private fun processHandshakeBuffer(buf: ByteBuffer) {
        while (!isClosed && !handedOffToUdp) {
            when (phase) {
                Phase.GREETING -> {
                    if (buf.remaining() < 2) return
                    buf.mark()
                    val ver = buf.get()
                    if (ver != Socks5Constants.VERSION) {
                        closeOnSelector()
                        return
                    }
                    val nMethods = buf.get().toInt() and 0xFF
                    if (nMethods <= 0) {
                        closeOnSelector()
                        return
                    }
                    if (buf.remaining() < nMethods) {
                        buf.reset()
                        return
                    }
                    val methods = ByteArray(nMethods)
                    buf.get(methods)
                    if (config.authEnabled) {
                        if (!methods.contains(Socks5Constants.METHOD_USER_PASS)) {
                            enqueueClientBytesAndClose(byteArrayOf(Socks5Constants.VERSION, Socks5Constants.METHOD_NO_ACCEPTABLE))
                            return
                        }
                        phase = Phase.AUTH
                        enqueueClientBytes(byteArrayOf(Socks5Constants.VERSION, Socks5Constants.METHOD_USER_PASS))
                    } else {
                        if (!methods.contains(Socks5Constants.METHOD_NO_AUTH)) {
                            enqueueClientBytesAndClose(byteArrayOf(Socks5Constants.VERSION, Socks5Constants.METHOD_NO_ACCEPTABLE))
                            return
                        }
                        phase = Phase.REQUEST
                        enqueueClientBytes(byteArrayOf(Socks5Constants.VERSION, Socks5Constants.METHOD_NO_AUTH))
                    }
                }

                Phase.AUTH -> {
                    if (buf.remaining() < 2) return
                    buf.mark()
                    val authVer = buf.get()
                    if (authVer != Socks5Constants.AUTH_VERSION) {
                        enqueueClientBytesAndClose(byteArrayOf(Socks5Constants.AUTH_VERSION, Socks5Constants.AUTH_FAILURE))
                        return
                    }
                    val uLen = buf.get().toInt() and 0xFF
                    if (buf.remaining() < uLen + 1) {
                        buf.reset()
                        return
                    }
                    val uBytes = ByteArray(uLen)
                    if (uLen > 0) buf.get(uBytes)
                    val pLen = buf.get().toInt() and 0xFF
                    if (buf.remaining() < pLen) {
                        buf.reset()
                        return
                    }
                    val pBytes = ByteArray(pLen)
                    if (pLen > 0) buf.get(pBytes)

                    val user = String(uBytes, Charsets.UTF_8)
                    val pass = String(pBytes, Charsets.UTF_8)
                    val ok = Socks5Codec.constantTimeEquals(config.username, user) &&
                        Socks5Codec.constantTimeEquals(config.password, pass)
                    if (!ok) {
                        enqueueClientBytesAndClose(byteArrayOf(Socks5Constants.AUTH_VERSION, Socks5Constants.AUTH_FAILURE))
                        return
                    }
                    phase = Phase.REQUEST
                    enqueueClientBytes(byteArrayOf(Socks5Constants.AUTH_VERSION, Socks5Constants.AUTH_SUCCESS))
                }

                Phase.REQUEST -> {
                    if (buf.remaining() < 4) return
                    buf.mark()
                    val reqVer = buf.get()
                    if (reqVer != Socks5Constants.VERSION) {
                        closeOnSelector()
                        return
                    }
                    val cmd = buf.get()
                    buf.get() // RSV
                    val atyp = buf.get()

                    val destAddr: SocksAddress = when (atyp) {
                        Socks5Constants.ATYP_IPV4 -> {
                            if (buf.remaining() < 4 + 2) {
                                buf.reset()
                                return
                            }
                            val raw = ByteArray(4)
                            buf.get(raw)
                            SocksAddress.Ipv4(InetAddress.getByAddress(raw) as Inet4Address)
                        }
                        Socks5Constants.ATYP_IPV6 -> {
                            if (buf.remaining() < 16 + 2) {
                                buf.reset()
                                return
                            }
                            val raw = ByteArray(16)
                            buf.get(raw)
                            SocksAddress.Ipv6(InetAddress.getByAddress(raw) as Inet6Address)
                        }
                        Socks5Constants.ATYP_DOMAIN -> {
                            if (buf.remaining() < 1) {
                                buf.reset()
                                return
                            }
                            val dLen = buf.get().toInt() and 0xFF
                            if (dLen <= 0) {
                                closeOnSelector()
                                return
                            }
                            if (buf.remaining() < dLen + 2) {
                                buf.reset()
                                return
                            }
                            val raw = ByteArray(dLen)
                            buf.get(raw)
                            SocksAddress.Domain(String(raw, Charsets.US_ASCII))
                        }
                        else -> {
                            sendReplyAndClose(Socks5Constants.REP_ADDR_TYPE_NOT_SUPPORTED)
                            return
                        }
                    }

                    val portHi = buf.get().toInt() and 0xFF
                    val portLo = buf.get().toInt() and 0xFF
                    val port = (portHi shl 8) or portLo

                    // Gate check (fail-closed when strictVpnBinding=true and VPN is not SERVING)
                    generation = registry.generation
                    val route = vpnGate.currentRoute()
                    if (route == null) {
                        server.recordGateRejected()
                        sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
                        return
                    }

                    server.recordHandled()
                    val (binder, resolver) = route
                    activeBinder = binder
                    destPort = port

                    when (cmd) {
                        Socks5Constants.CMD_CONNECT -> {
                            trackedSession = registry.registerIfCurrent(generation, SessionType.TCP) {
                                forceCloseFromAnyThread()
                            }
                            if (trackedSession == null || !routeCurrent()) {
                                sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
                                return
                            }
                            // Capture any pipelined client payload cleanly before leaving handshake phase
                            if (buf.hasRemaining()) {
                                val rem = ByteBuffer.allocate(buf.remaining())
                                rem.put(buf)
                                rem.flip()
                                pipelinedClientData = rem
                            }
                            handshakeBuf = null
                            // Pause client reads until outbound TCP connect finishes
                            updateInterest(clientKey, remove = SelectionKey.OP_READ)
                            when (destAddr) {
                                is SocksAddress.Ipv4 -> startOutboundConnect(destAddr.address)
                                is SocksAddress.Ipv6 -> startOutboundConnect(destAddr.address)
                                is SocksAddress.Domain -> {
                                    phase = Phase.RESOLVING_DNS
                                    server.resolveAsync(worker, generation, resolver, destAddr.host) { resolvedIp, err ->
                                        if (isClosed) return@resolveAsync
                                        if (err != null || resolvedIp == null) {
                                            sendReplyAndClose(Socks5Constants.REP_HOST_UNREACHABLE)
                                        } else {
                                            startOutboundConnect(resolvedIp)
                                        }
                                    }
                                }
                            }
                            return
                        }
                        Socks5Constants.CMD_UDP_ASSOCIATE -> {
                            handoffToUdp(destAddr, port, binder, resolver)
                            return
                        }
                        else -> {
                            sendReplyAndClose(Socks5Constants.REP_COMMAND_NOT_SUPPORTED)
                            return
                        }
                    }
                }

                else -> return
            }
        }
    }

    private fun handoffToUdp(
        declaredAddr: SocksAddress,
        declaredPort: Int,
        binder: OutboundSocketBinder,
        resolver: HostResolver
    ) {
        handedOffToUdp = true
        val key = clientKey
        clientKey = null
        handshakeBuf = null
        worker.onTcpSessionRemoved(this)
        worker.startUdpSessionOnSelector(
            controlChannel = clientChannel,
            generation = generation,
            controlKey = key,
            declaredClientAddr = declaredAddr,
            declaredClientPort = declaredPort,
            binder = binder,
            resolver = resolver
        )
        closedFlag.set(true)
        phase = Phase.CLOSED
    }

    private fun routeCurrent(): Boolean =
        !isClosed && generation == registry.generation && activeBinder === vpnGate.currentBinder()

    private fun startOutboundConnect(targetIp: InetAddress) {
        if (isClosed) return
        // Re-check gate in case VPN dropped while DNS was resolving
        val binder = activeBinder
        if (binder == null || !routeCurrent()) {
            sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
            return
        }

        val out = try {
            val ch = SocketChannel.open()
            outboundChannel = ch
            ch.configureBlocking(false)
            runCatching { ch.socket().tcpNoDelay = true }
            binder.bindTcpChannel(ch, targetIp)
            if (!routeCurrent()) {
                closeOnSelector()
                return
            }
            ch
        } catch (_: Exception) {
            runCatching { outboundChannel?.close() }
            outboundChannel = null
            if (!isClosed) sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
            return
        }

        connectStartedAtMs = System.currentTimeMillis()
        phase = Phase.CONNECTING

        try {
            val connectedNow = out.connect(InetSocketAddress(targetIp, destPort))
            if (connectedNow) {
                outboundKey = out.register(selector, 0, outboundHandler)
                onOutboundConnected()
            } else {
                outboundKey = out.register(selector, SelectionKey.OP_CONNECT, outboundHandler)
            }
        } catch (_: ConnectException) {
            runCatching { out.close() }
            outboundChannel = null
            sendReplyAndClose(Socks5Constants.REP_CONNECTION_REFUSED)
        } catch (_: Exception) {
            runCatching { out.close() }
            outboundChannel = null
            sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
        }
    }

    private fun handleOutboundConnectable() {
        val out = outboundChannel ?: return
        if (isClosed) return
        try {
            if (!out.finishConnect()) return
        } catch (_: ConnectException) {
            sendReplyAndClose(Socks5Constants.REP_CONNECTION_REFUSED)
            return
        } catch (_: Exception) {
            sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
            return
        }
        updateInterest(outboundKey, remove = SelectionKey.OP_CONNECT)
        onOutboundConnected()
    }

    private fun onOutboundConnected() {
        if (isClosed) return
        // Final gate check before opening relay
        if (!routeCurrent()) {
            sendReplyAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
            return
        }
        val out = outboundChannel ?: return
        phase = Phase.RELAYING
        lastActivityMs = worker.approxNowMs

        val localSocket = out.socket()
        val reply = Socks5Codec.buildReply(
            Socks5Constants.REP_SUCCEEDED,
            localSocket.localAddress,
            localSocket.localPort
        )
        enqueueClientBytes(reply)

        // Forward any pipelined client bytes that arrived alongside the SOCKS5 request
        val extra = pipelinedClientData
        pipelinedClientData = null
        if (extra != null && extra.hasRemaining()) {
            writeOrQueueToOutbound(extra)
        }

        if (!isClosed) {
            if (c2sPending == null) {
                updateInterest(clientKey, add = SelectionKey.OP_READ)
            }
            if (s2cPending == null) {
                updateInterest(outboundKey, add = SelectionKey.OP_READ)
            }
        }
    }

    // ==================== Bidirectional Non-Blocking Relay ====================

    private fun relayClientToOutbound(scratch: ByteBuffer) {
        val out = outboundChannel ?: return
        if (c2sPending != null) {
            updateInterest(clientKey, remove = SelectionKey.OP_READ)
            return
        }
        val cap = scratch.capacity()
        var reads = 0
        while (reads < MAX_READS_PER_WAKEUP && !isClosed && c2sPending == null) {
            scratch.clear()
            val n = try {
                clientChannel.read(scratch)
            } catch (_: IOException) {
                closeOnSelector()
                return
            }
            if (n < 0) {
                clientEof = true
                updateInterest(clientKey, remove = SelectionKey.OP_READ)
                runCatching { out.shutdownOutput() }
                if (halfClosedAtMs == 0L) halfClosedAtMs = System.currentTimeMillis()
                if (outboundEof && s2cPending == null) {
                    closeOnSelector()
                }
                return
            }
            if (n == 0) return
            lastActivityMs = worker.approxNowMs
            scratch.flip()
            writeOrQueueToOutbound(scratch)
            reads++
            // Non-blocking TCP read() drains all available kernel recv bytes up to cap;
            // only loop again when the 64KB scratch filled completely to avoid an extra EAGAIN syscall.
            if (n < cap) return
        }
    }

    private fun writeOrQueueToOutbound(src: ByteBuffer) {
        val out = outboundChannel ?: return
        try {
            out.write(src)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (src.hasRemaining()) {
            val copy = worker.acquireDirectBuffer(src.remaining())
            copy.put(src)
            copy.flip()
            c2sPending = copy
            updateInterest(clientKey, remove = SelectionKey.OP_READ)
            updateInterest(outboundKey, add = SelectionKey.OP_WRITE)
        }
    }

    private fun handleOutboundWritable() {
        val out = outboundChannel ?: return
        val pending = c2sPending
        if (pending == null) {
            updateInterest(outboundKey, remove = SelectionKey.OP_WRITE)
            return
        }
        val written = try {
            out.write(pending)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (written > 0) {
            lastActivityMs = worker.approxNowMs
        }
        if (!pending.hasRemaining()) {
            c2sPending = null
            worker.releaseDirectBuffer(pending)
            updateInterest(outboundKey, remove = SelectionKey.OP_WRITE)
            if (clientEof) {
                runCatching { out.shutdownOutput() }
                if (halfClosedAtMs == 0L) halfClosedAtMs = System.currentTimeMillis()
                if (outboundEof && s2cPending == null) {
                    closeOnSelector()
                }
            } else {
                updateInterest(clientKey, add = SelectionKey.OP_READ)
            }
        }
    }

    private fun handleOutboundReadable(scratch: ByteBuffer) {
        if (isClosed) return
        val out = outboundChannel ?: return
        if (s2cPending != null) {
            updateInterest(outboundKey, remove = SelectionKey.OP_READ)
            return
        }
        val cap = scratch.capacity()
        var reads = 0
        while (reads < MAX_READS_PER_WAKEUP && !isClosed && s2cPending == null) {
            scratch.clear()
            val n = try {
                out.read(scratch)
            } catch (_: IOException) {
                closeOnSelector()
                return
            }
            if (n < 0) {
                outboundEof = true
                updateInterest(outboundKey, remove = SelectionKey.OP_READ)
                runCatching { clientChannel.shutdownOutput() }
                if (halfClosedAtMs == 0L) halfClosedAtMs = System.currentTimeMillis()
                if (clientEof && c2sPending == null) {
                    closeOnSelector()
                }
                return
            }
            if (n == 0) return
            lastActivityMs = worker.approxNowMs
            scratch.flip()
            writeOrQueueToClient(scratch)
            reads++
            if (n < cap) return
        }
    }

    private fun writeOrQueueToClient(src: ByteBuffer) {
        try {
            clientChannel.write(src)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (src.hasRemaining()) {
            val copy = worker.acquireDirectBuffer(src.remaining())
            copy.put(src)
            copy.flip()
            s2cPending = copy
            updateInterest(outboundKey, remove = SelectionKey.OP_READ)
            updateInterest(clientKey, add = SelectionKey.OP_WRITE)
        }
    }

    private fun handleClientWritable() {
        val pending = s2cPending
        if (pending == null) {
            updateInterest(clientKey, remove = SelectionKey.OP_WRITE)
            if (closeAfterClientFlush) closeOnSelector()
            return
        }
        if (phase == Phase.CLOSING) {
            lastActivityMs = System.currentTimeMillis()
        }
        val written = try {
            clientChannel.write(pending)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (written > 0) {
            lastActivityMs = worker.approxNowMs
        }
        if (!pending.hasRemaining()) {
            s2cPending = null
            worker.releaseDirectBuffer(pending)
            updateInterest(clientKey, remove = SelectionKey.OP_WRITE)
            if (closeAfterClientFlush) {
                closeOnSelector()
                return
            }
            if (phase == Phase.RELAYING) {
                if (outboundEof) {
                    runCatching { clientChannel.shutdownOutput() }
                    if (halfClosedAtMs == 0L) halfClosedAtMs = System.currentTimeMillis()
                    if (clientEof && c2sPending == null) {
                        closeOnSelector()
                    }
                } else {
                    updateInterest(outboundKey, add = SelectionKey.OP_READ)
                }
            }
        }
    }

    // ==================== Client Reply Helpers ====================

    private fun enqueueClientBytes(bytes: ByteArray) {
        val existing = s2cPending
        val combined = if (existing != null && existing.hasRemaining()) {
            val buf = ByteBuffer.allocate(existing.remaining() + bytes.size).apply {
                put(existing)
                put(bytes)
                flip()
            }
            s2cPending = null
            worker.releaseDirectBuffer(existing)
            buf
        } else {
            ByteBuffer.wrap(bytes)
        }
        try {
            clientChannel.write(combined)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (combined.hasRemaining()) {
            val rem = worker.acquireDirectBuffer(combined.remaining())
            rem.put(combined)
            rem.flip()
            s2cPending = rem
            updateInterest(outboundKey, remove = SelectionKey.OP_READ)
            updateInterest(clientKey, add = SelectionKey.OP_WRITE)
        } else {
            s2cPending = null
        }
    }

    private fun enqueueClientBytesAndClose(bytes: ByteArray) {
        phase = Phase.CLOSING
        closeAfterClientFlush = true
        updateInterest(clientKey, remove = SelectionKey.OP_READ)
        enqueueClientBytes(bytes)
        if (s2cPending == null) {
            closeOnSelector()
        }
    }

    private fun sendReplyAndClose(rep: Byte) {
        enqueueClientBytesAndClose(Socks5Codec.buildReply(rep, null, 0))
    }

    private fun updateInterest(key: SelectionKey?, add: Int = 0, remove: Int = 0) {
        if (key == null || !key.isValid) return
        val cur = key.interestOps()
        val next = (cur or add) and remove.inv()
        if (next != cur) {
            key.interestOps(next)
        }
    }

    companion object {
        private const val HANDSHAKE_TIMEOUT_MS = 10_000L
        private const val OUTBOUND_CONNECT_TIMEOUT_MS = 10_000L
        private const val HALF_CLOSE_TIMEOUT_MS = 30_000L
        private const val MAX_READS_PER_WAKEUP = 8
    }
}
