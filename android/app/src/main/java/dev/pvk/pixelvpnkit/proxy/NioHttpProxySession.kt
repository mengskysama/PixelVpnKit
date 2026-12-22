package dev.pvk.pixelvpnkit.proxy

import dev.pvk.pixelvpnkit.data.AppLog
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean

internal interface HttpNioChannelHandler {
    fun onConnectable(key: SelectionKey)
    fun onReadable(key: SelectionKey, scratch: ByteBuffer)
    fun onWritable(key: SelectionKey)
}

internal data class UpstreamHandoff(
    val clientChannel: SocketChannel,
    val isConnect: Boolean,
    val host: String,
    val port: Int,
    val rewrittenPlainHeader: ByteArray?,
    val pipelinedClientData: ByteArray?
)

/**
 * Pure Java NIO non-blocking session for the local 127.0.0.1:18088 HTTP CONNECT / plain-HTTP
 * split proxy:
 * - Zero per-connection threads for direct traffic (scales cleanly to 1,000+ concurrent tunnels).
 * - Preserves pipelined request bodies / ClientHello bytes after `\r\n\r\n`.
 * - Proper TCP backpressure (`OP_READ`/`OP_WRITE` toggling) & TCP half-close handling.
 * - Matched Google VPN handshake domains are handed off cleanly to the dedicated upstream pool.
 */
internal class NioHttpProxySession(
    private val server: HandshakeSplitProxyServer,
    private val selector: Selector,
    private val clientChannel: SocketChannel
) : HttpNioChannelHandler {

    private enum class Phase {
        READING_HEADER,
        RESOLVING_DNS,
        CONNECTING_OUTBOUND,
        RELAYING,
        CLOSING,
        CLOSED
    }

    private var phase: Phase = Phase.READING_HEADER
    private val closedFlag = AtomicBoolean(false)
    private var handedOffToUpstream = false
    private var countedAsDirect = false

    private var clientKey: SelectionKey? = null
    private var outboundChannel: SocketChannel? = null
    private var outboundKey: SelectionKey? = null

    private var headerBuf: ByteBuffer? = ByteBuffer.allocate(INITIAL_HEADER_BUF_SIZE)
    private var isConnectRequest = false
    private var targetHost = ""
    private var targetPort = 0
    private var rewrittenPlainHeader: ByteArray? = null
    private var pipelinedClientData: ByteArray? = null

    // Per-direction backpressure buffers (allocated on demand only on partial writes)
    private var c2sPending: ByteBuffer? = null
    private var s2cPending: ByteBuffer? = null
    private var closeAfterClientFlush = false
    private var clientEof = false
    private var outboundEof = false

    private val createdAtMs = System.currentTimeMillis()
    private var connectStartedAtMs = 0L
    private var lastActivityMs = createdAtMs
    private var halfClosedAtMs = 0L

    val isClosed: Boolean get() = closedFlag.get()

    fun startOnSelector(): Boolean {
        return try {
            clientChannel.configureBlocking(false)
            runCatching { clientChannel.socket().tcpNoDelay = true }
            clientKey = clientChannel.register(selector, SelectionKey.OP_READ, this)
            true
        } catch (_: Exception) {
            closeOnSelector()
            false
        }
    }

    override fun onConnectable(key: SelectionKey) {
        if (isClosed) return
        if (key !== outboundKey || phase != Phase.CONNECTING_OUTBOUND) return
        val out = outboundChannel ?: return
        lastActivityMs = System.currentTimeMillis()
        val finished = try {
            out.finishConnect()
        } catch (e: IOException) {
            AppLog.d("HandshakeProxy", "Direct connect failed $targetHost:$targetPort: ${e.message}")
            sendErrorAndClose("502 Bad Gateway")
            return
        }
        if (finished) {
            onOutboundConnected()
        }
    }

    override fun onReadable(key: SelectionKey, scratch: ByteBuffer) {
        if (isClosed) return
        when {
            key === clientKey -> handleClientReadable(scratch)
            key === outboundKey -> handleOutboundReadable(scratch)
        }
    }

    override fun onWritable(key: SelectionKey) {
        if (isClosed) return
        when {
            key === clientKey -> handleClientWritable()
            key === outboundKey -> handleOutboundWritable()
        }
    }

    fun checkTimeout(nowMs: Long) {
        if (isClosed) return
        when (phase) {
            Phase.READING_HEADER -> {
                if (nowMs - createdAtMs > HEADER_READ_TIMEOUT_MS) {
                    closeOnSelector()
                }
            }
            Phase.RESOLVING_DNS, Phase.CONNECTING_OUTBOUND -> {
                val base = if (connectStartedAtMs > 0L) connectStartedAtMs else createdAtMs
                if (nowMs - base > CONNECT_TIMEOUT_MS) {
                    sendErrorAndClose("504 Gateway Timeout")
                }
            }
            Phase.RELAYING -> {
                if (halfClosedAtMs > 0L && nowMs - halfClosedAtMs > HALF_CLOSE_TIMEOUT_MS) {
                    closeOnSelector()
                } else if (nowMs - lastActivityMs > IDLE_TIMEOUT_MS) {
                    closeOnSelector()
                }
            }
            Phase.CLOSING -> {
                if (nowMs - lastActivityMs > HEADER_READ_TIMEOUT_MS) {
                    closeOnSelector()
                }
            }
            Phase.CLOSED -> Unit
        }
    }

    fun closeOnSelector() {
        if (!closedFlag.compareAndSet(false, true)) return
        phase = Phase.CLOSED
        runCatching { clientKey?.cancel() }
        runCatching { outboundKey?.cancel() }
        clientKey = null
        outboundKey = null
        if (!handedOffToUpstream) {
            runCatching { clientChannel.close() }
        }
        runCatching { outboundChannel?.close() }
        outboundChannel = null
        headerBuf = null
        rewrittenPlainHeader = null
        pipelinedClientData = null
        c2sPending = null
        s2cPending = null
        server.onNioSessionRemoved(this, countedAsDirect)
    }

    // ==================== Client Header Parsing ====================

    private fun handleClientReadable(scratch: ByteBuffer) {
        lastActivityMs = System.currentTimeMillis()
        when (phase) {
            Phase.READING_HEADER -> readHeaderBytes()
            Phase.RELAYING -> relayClientToOutbound(scratch)
            else -> updateInterest(clientKey, remove = SelectionKey.OP_READ)
        }
    }

    private fun readHeaderBytes() {
        var buf = headerBuf ?: return
        if (!buf.hasRemaining()) {
            if (buf.capacity() >= HandshakeSplitProxyServer.MAX_HEADER_BYTES) {
                sendErrorAndClose("431 Request Header Fields Too Large")
                return
            }
            val nextCap = (buf.capacity() * 2).coerceAtMost(HandshakeSplitProxyServer.MAX_HEADER_BYTES)
            val expanded = ByteBuffer.allocate(nextCap)
            buf.flip()
            expanded.put(buf)
            headerBuf = expanded
            buf = expanded
        }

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

        val headerEnd = findHeaderEnd(buf)
        if (headerEnd < 0) {
            if (buf.position() >= HandshakeSplitProxyServer.MAX_HEADER_BYTES) {
                sendErrorAndClose("431 Request Header Fields Too Large")
            }
            return
        }

        val totalRead = buf.position()
        val arr = buf.array()
        val headerText = String(arr, 0, headerEnd, Charsets.ISO_8859_1)
        if (totalRead > headerEnd) {
            val extraLen = totalRead - headerEnd
            pipelinedClientData = ByteArray(extraLen).also {
                System.arraycopy(arr, headerEnd, it, 0, extraLen)
            }
        }
        headerBuf = null

        parseAndDispatchRequest(headerText)
    }

    private fun findHeaderEnd(buf: ByteBuffer): Int {
        val arr = buf.array()
        val limit = buf.position()
        if (limit < 4) return -1
        for (i in 0..limit - 4) {
            if (arr[i] == '\r'.code.toByte() &&
                arr[i + 1] == '\n'.code.toByte() &&
                arr[i + 2] == '\r'.code.toByte() &&
                arr[i + 3] == '\n'.code.toByte()
            ) {
                return i + 4
            }
        }
        return -1
    }

    private fun parseAndDispatchRequest(headerText: String) {
        val lines = headerText.split("\r\n")
        val reqLine = lines.firstOrNull()?.trim().orEmpty()
        val parts = reqLine.split(' ')
        if (parts.size < 3) {
            sendErrorAndClose("400 Bad Request")
            return
        }
        val method = parts[0].uppercase()
        val target = parts[1]
        val httpVer = parts[2]

        if (method == "CONNECT") {
            val (host, port) = HandshakeSplitProxyServer.parseAuthority(target, 443)
            if (host.isEmpty() || port !in 1..65535) {
                sendErrorAndClose("400 Bad Request")
                return
            }
            if (server.isSelfLoop(host, port)) {
                sendErrorAndClose("403 Forbidden")
                return
            }
            isConnectRequest = true
            targetHost = host
            targetPort = port
            rewrittenPlainHeader = null
        } else {
            val parsed = HandshakeSplitProxyServer.parsePlainHttpTarget(target, lines)
            if (parsed == null) {
                sendErrorAndClose("400 Bad Request")
                return
            }
            val (host, port, originPath) = parsed
            if (server.isSelfLoop(host, port)) {
                sendErrorAndClose("403 Forbidden")
                return
            }
            isConnectRequest = false
            targetHost = host
            targetPort = port
            rewrittenPlainHeader = HandshakeSplitProxyServer.rewritePlainHttpRequest(
                method, originPath, httpVer, host, port, lines
            )
        }

        // Route matched Google VPN handshake/auth domains to the dedicated upstream handoff pool
        if (HandshakeSplitProxyServer.shouldRouteViaUpstream(targetHost)) {
            val handoff = UpstreamHandoff(
                clientChannel = clientChannel,
                isConnect = isConnectRequest,
                host = targetHost,
                port = targetPort,
                rewrittenPlainHeader = rewrittenPlainHeader,
                pipelinedClientData = pipelinedClientData
            )
            if (!server.queueUpstreamHandoffOnSelector(handoff)) {
                sendErrorAndClose("503 Service Unavailable")
                return
            }
            handedOffToUpstream = true
            closeOnSelector()
            return
        }

        // Direct NIO path (99.9%+ of traffic — zero per-connection threads)
        countedAsDirect = true
        server.onDirectSessionStarted()
        updateInterest(clientKey, remove = SelectionKey.OP_READ)
        connectStartedAtMs = System.currentTimeMillis()

        if (HandshakeSplitProxyServer.isIpLiteral(targetHost)) {
            val ip = try {
                InetAddress.getByName(targetHost)
            } catch (_: Exception) {
                sendErrorAndClose("502 Bad Gateway")
                return
            }
            beginDirectConnect(ip)
        } else {
            phase = Phase.RESOLVING_DNS
            val hostToResolve = targetHost
            server.resolveDirectAsync(hostToResolve) { ip, err ->
                if (isClosed || phase != Phase.RESOLVING_DNS) return@resolveDirectAsync
                if (err != null || ip == null) {
                    AppLog.d("HandshakeProxy", "DNS failed $hostToResolve: ${err?.message}")
                    sendErrorAndClose("502 Bad Gateway")
                    return@resolveDirectAsync
                }
                beginDirectConnect(ip)
            }
        }
    }

    private fun beginDirectConnect(ip: InetAddress) {
        if (isClosed) return
        phase = Phase.CONNECTING_OUTBOUND
        connectStartedAtMs = System.currentTimeMillis()
        var out: SocketChannel? = null
        try {
            out = SocketChannel.open()
            out.configureBlocking(false)
            runCatching { out.socket().tcpNoDelay = true }
            outboundChannel = out
            val connectedNow = out.connect(InetSocketAddress(ip, targetPort))
            if (connectedNow) {
                outboundKey = out.register(selector, SelectionKey.OP_READ, this)
                onOutboundConnected()
            } else {
                outboundKey = out.register(selector, SelectionKey.OP_CONNECT, this)
            }
        } catch (e: Exception) {
            runCatching { out?.close() }
            outboundChannel = null
            outboundKey = null
            AppLog.d("HandshakeProxy", "Direct dial failed $targetHost:$targetPort: ${e.message}")
            sendErrorAndClose("502 Bad Gateway")
        }
    }

    private fun onOutboundConnected() {
        if (isClosed) return
        phase = Phase.RELAYING
        lastActivityMs = System.currentTimeMillis()

        if (isConnectRequest) {
            enqueueClientBytes(CONNECT_ESTABLISHED_BYTES)
            val extra = pipelinedClientData
            pipelinedClientData = null
            if (extra != null && extra.isNotEmpty()) {
                writeOrQueueToOutbound(ByteBuffer.wrap(extra))
            }
        } else {
            val header = rewrittenPlainHeader
            rewrittenPlainHeader = null
            val extra = pipelinedClientData
            pipelinedClientData = null
            val initial = when {
                header != null && extra != null && extra.isNotEmpty() -> {
                    ByteArray(header.size + extra.size).also {
                        System.arraycopy(header, 0, it, 0, header.size)
                        System.arraycopy(extra, 0, it, header.size, extra.size)
                    }
                }
                header != null -> header
                extra != null -> extra
                else -> null
            }
            if (initial != null && initial.isNotEmpty()) {
                writeOrQueueToOutbound(ByteBuffer.wrap(initial))
            }
        }

        if (isClosed) return
        updateInterest(outboundKey, remove = SelectionKey.OP_CONNECT)
        if (s2cPending == null) {
            updateInterest(outboundKey, add = SelectionKey.OP_READ)
        }
        if (c2sPending == null) {
            updateInterest(clientKey, add = SelectionKey.OP_READ)
        }
    }

    // ==================== Bidirectional Non-Blocking Relay ====================

    private fun relayClientToOutbound(scratch: ByteBuffer) {
        val out = outboundChannel ?: return
        if (c2sPending != null) {
            updateInterest(clientKey, remove = SelectionKey.OP_READ)
            return
        }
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
        scratch.flip()
        writeOrQueueToOutbound(scratch)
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
            val copy = ByteBuffer.allocate(src.remaining())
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
        lastActivityMs = System.currentTimeMillis()
        try {
            out.write(pending)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (!pending.hasRemaining()) {
            c2sPending = null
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
        lastActivityMs = System.currentTimeMillis()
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
        scratch.flip()
        writeOrQueueToClient(scratch)
    }

    private fun writeOrQueueToClient(src: ByteBuffer) {
        try {
            clientChannel.write(src)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (src.hasRemaining()) {
            val copy = ByteBuffer.allocate(src.remaining())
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
        lastActivityMs = System.currentTimeMillis()
        try {
            clientChannel.write(pending)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (!pending.hasRemaining()) {
            s2cPending = null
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

    private fun enqueueClientBytes(bytes: ByteArray) {
        val existing = s2cPending
        val combined = if (existing != null && existing.hasRemaining()) {
            ByteBuffer.allocate(existing.remaining() + bytes.size).apply {
                put(existing)
                put(bytes)
                flip()
            }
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
            val rem = ByteBuffer.allocate(combined.remaining())
            rem.put(combined)
            rem.flip()
            s2cPending = rem
            updateInterest(outboundKey, remove = SelectionKey.OP_READ)
            updateInterest(clientKey, add = SelectionKey.OP_WRITE)
        } else {
            s2cPending = null
        }
    }

    private fun sendErrorAndClose(status: String) {
        if (isClosed) return
        phase = Phase.CLOSING
        closeAfterClientFlush = true
        lastActivityMs = System.currentTimeMillis()
        updateInterest(clientKey, remove = SelectionKey.OP_READ)
        val resp = "HTTP/1.1 $status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            .toByteArray(Charsets.US_ASCII)
        enqueueClientBytes(resp)
        if (s2cPending == null) {
            closeOnSelector()
        }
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
        private const val INITIAL_HEADER_BUF_SIZE = 4096
        private const val HEADER_READ_TIMEOUT_MS = 10_000L
        private const val CONNECT_TIMEOUT_MS = 10_000L
        private const val HALF_CLOSE_TIMEOUT_MS = 30_000L
        private const val IDLE_TIMEOUT_MS = 300_000L
        private val CONNECT_ESTABLISHED_BYTES =
            "HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.US_ASCII)
    }
}
