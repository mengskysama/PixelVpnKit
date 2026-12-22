package dev.pvk.pixelvpnkit.socks5

import dev.pvk.pixelvpnkit.vpn.HostResolver
import dev.pvk.pixelvpnkit.vpn.VpnOutboundGate
import dev.pvk.pixelvpnkit.vpn.OutboundSocketBinder
import java.io.IOException
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Non-blocking Java NIO RFC 1928 UDP ASSOCIATE session running completely on the Socks5Server Selector:
 * - Zero threads per UDP association!
 * - Monitors control TCP SocketChannel on the same selector (instant teardown on control close).
 * - Binds inbound LAN DatagramChannel on controlLocalIp:0 (never 0.0.0.0).
 * - Binds outbound IPv4/IPv6 DatagramChannels via OutboundSocketBinder before sending.
 */
internal class NioUdpSession(
    private val server: Socks5Server,
    private val worker: Socks5Server.NioWorker,
    private val controlChannel: SocketChannel,
    private val generation: Long,
    private val vpnGate: VpnOutboundGate,
    private var controlKey: SelectionKey?,
    private val declaredClientAddr: SocksAddress,
    private val declaredClientPort: Int,
    private val binder: OutboundSocketBinder,
    private val resolver: HostResolver,
    private val registry: SessionRegistry,
    private val idleTimeoutMs: Long
) {
    private val selector: Selector get() = worker.selector
    private val expectedClientIp: InetAddress = controlChannel.socket().inetAddress
    private val controlLocalIp: InetAddress = controlChannel.socket().localAddress

    private var inboundChannel: DatagramChannel? = null
    private var inboundKey: SelectionKey? = null
    private var outboundV4Channel: DatagramChannel? = null
    private var outboundV4Key: SelectionKey? = null
    private var outboundV6Channel: DatagramChannel? = null
    private var outboundV6Key: SelectionKey? = null

    private var clientUdpPeer: InetSocketAddress? = null
    private var controlWritePending: ByteBuffer? = null
    private var lastActivityMs: Long = System.currentTimeMillis()

    private var trackedSession: TrackedSession? = null
    private val closedFlag = AtomicBoolean(false)

    val isClosed: Boolean get() = closedFlag.get()

    private val controlHandler = object : NioChannelHandler {
        override fun onReadable(key: SelectionKey, scratch: ByteBuffer) {
            scratch.clear()
            val n = try {
                controlChannel.read(scratch)
            } catch (_: IOException) {
                closeOnSelector()
                return
            }
            if (n < 0) {
                closeOnSelector()
            }
        }

        override fun onWritable(key: SelectionKey) {
            val pending = controlWritePending
            if (pending == null) {
                if (key.isValid) key.interestOps(key.interestOps() and SelectionKey.OP_WRITE.inv())
                return
            }
            try {
                controlChannel.write(pending)
            } catch (_: IOException) {
                closeOnSelector()
                return
            }
            if (!pending.hasRemaining()) {
                controlWritePending = null
                if (key.isValid) key.interestOps(key.interestOps() and SelectionKey.OP_WRITE.inv())
            }
        }
    }

    private val inboundHandler = object : NioChannelHandler {
        override fun onReadable(key: SelectionKey, scratch: ByteBuffer) {
            handleInboundDatagram(scratch)
        }
    }

    private val outboundV4Handler = object : NioChannelHandler {
        override fun onReadable(key: SelectionKey, scratch: ByteBuffer) {
            val ch = outboundV4Channel ?: return
            handleOutboundDatagram(ch, scratch)
        }
    }

    private val outboundV6Handler = object : NioChannelHandler {
        override fun onReadable(key: SelectionKey, scratch: ByteBuffer) {
            val ch = outboundV6Channel ?: return
            handleOutboundDatagram(ch, scratch)
        }
    }

    fun startOnSelector(): Boolean {
        trackedSession = registry.registerIfCurrent(generation, SessionType.UDP) { forceCloseFromAnyThread() }
        if (trackedSession == null || vpnGate.currentBinder() !== binder) {
            sendControlErrorAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
            return false
        }
        val inbound = try {
            DatagramChannel.open().also { inboundChannel = it }.apply {
                configureBlocking(false)
                bind(InetSocketAddress(controlLocalIp, 0))
            }
        } catch (_: Exception) {
            sendControlErrorAndClose(Socks5Constants.REP_GENERAL_FAILURE)
            return false
        }

        val outV4 = try {
            createBoundOutboundUdpChannel(ipv6 = false)
        } catch (_: Exception) {
            runCatching { inbound.close() }
            sendControlErrorAndClose(Socks5Constants.REP_NETWORK_UNREACHABLE)
            return false
        }

        outboundV4Channel = outV4

        clientUdpPeer = if (declaredClientPort > 0) {
            val addr = when (declaredClientAddr) {
                is SocksAddress.Ipv4 -> if (!declaredClientAddr.address.isAnyLocalAddress) declaredClientAddr.address else expectedClientIp
                is SocksAddress.Ipv6 -> if (!declaredClientAddr.address.isAnyLocalAddress) declaredClientAddr.address else expectedClientIp
                is SocksAddress.Domain -> expectedClientIp
            }
            InetSocketAddress(addr, declaredClientPort)
        } else {
            null
        }

        try {
            inboundKey = inbound.register(selector, SelectionKey.OP_READ, inboundHandler)
            outboundV4Key = outV4.register(selector, SelectionKey.OP_READ, outboundV4Handler)
            val ck = controlKey
            if (ck != null && ck.isValid) {
                ck.attach(controlHandler)
                ck.interestOps(SelectionKey.OP_READ)
            } else {
                controlKey = controlChannel.register(selector, SelectionKey.OP_READ, controlHandler)
            }
        } catch (_: Exception) {
            closeOnSelector()
            return false
        }

        if (isClosed || generation != registry.generation || vpnGate.currentBinder() !== binder) {
            closeOnSelector()
            return false
        }

        val localAddr = inbound.socket().localAddress
        val localPort = inbound.socket().localPort
        val reply = Socks5Codec.buildReply(Socks5Constants.REP_SUCCEEDED, localAddr, localPort)
        writeControlBytes(reply)
        return true
    }

    fun checkIdleTimeout(nowMs: Long) {
        if (!isClosed && nowMs - lastActivityMs >= idleTimeoutMs) {
            closeOnSelector()
        }
    }

    fun forceCloseFromAnyThread() {
        if (closedFlag.compareAndSet(false, true)) {
            runCatching { inboundChannel?.close() }
            runCatching { outboundV4Channel?.close() }
            runCatching { outboundV6Channel?.close() }
            runCatching { controlChannel.close() }
            worker.postTask { cleanupAfterClose() }
        }
    }

    fun closeOnSelector() {
        if (!closedFlag.compareAndSet(false, true)) {
            cleanupAfterClose()
            return
        }
        cleanupAfterClose()
    }

    private fun cleanupAfterClose() {
        val ts = trackedSession
        trackedSession = null
        if (ts != null) {
            registry.unregister(ts)
        }
        runCatching { controlKey?.cancel() }
        runCatching { inboundKey?.cancel() }
        runCatching { outboundV4Key?.cancel() }
        runCatching { outboundV6Key?.cancel() }
        controlKey = null
        inboundKey = null
        outboundV4Key = null
        outboundV6Key = null
        runCatching { inboundChannel?.close() }
        runCatching { outboundV4Channel?.close() }
        runCatching { outboundV6Channel?.close() }
        runCatching { controlChannel.close() }
        inboundChannel = null
        outboundV4Channel = null
        outboundV6Channel = null
        controlWritePending = null
        worker.onUdpSessionRemoved(this)
    }

    private fun handleInboundDatagram(scratch: ByteBuffer) {
        val inbound = inboundChannel ?: return
        if (isClosed) return

        // Drain up to a bounded batch of waiting datagrams per wakeup
        repeat(16) {
            scratch.clear()
            val sender = try {
                inbound.receive(scratch) as? InetSocketAddress
            } catch (_: IOException) {
                closeOnSelector()
                return
            } ?: return

            if (sender.address != expectedClientIp && !sender.address.isLoopbackAddress) {
                return@repeat
            }
            clientUdpPeer = sender
            lastActivityMs = System.currentTimeMillis()

            val len = scratch.position()
            if (len < 10) return@repeat
            scratch.flip()
            val raw = ByteArray(len)
            scratch.get(raw)

            val parsed = Socks5Codec.parseUdpDatagram(raw, len) ?: return@repeat
            val payload = raw.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength)

            when (val dst = parsed.destAddress) {
                is SocksAddress.Ipv4 -> sendOutboundPayload(dst.address, parsed.destPort, payload)
                is SocksAddress.Ipv6 -> sendOutboundPayload(dst.address, parsed.destPort, payload)
                is SocksAddress.Domain -> {
                    server.resolveAsync(worker, generation, resolver, dst.host) { ip, _ ->
                        if (!isClosed && ip != null) {
                            sendOutboundPayload(ip, parsed.destPort, payload)
                        }
                    }
                }
            }
        }
    }

    private fun sendOutboundPayload(targetIp: InetAddress, targetPort: Int, payload: ByteArray) {
        if (isClosed || generation != registry.generation) return
        val outCh = if (targetIp is Inet6Address) {
            getOrCreateOutboundV6() ?: return
        } else {
            outboundV4Channel ?: return
        }
        if (isClosed || generation != registry.generation) return
        runCatching {
            outCh.send(ByteBuffer.wrap(payload), InetSocketAddress(targetIp, targetPort))
        }
    }

    private fun getOrCreateOutboundV6(): DatagramChannel? {
        outboundV6Channel?.let { return it }
        return try {
            val ch = createBoundOutboundUdpChannel(ipv6 = true)
            outboundV6Channel = ch
            outboundV6Key = ch.register(selector, SelectionKey.OP_READ, outboundV6Handler)
            ch
        } catch (_: Exception) {
            null
        }
    }

    private fun handleOutboundDatagram(outbound: DatagramChannel, scratch: ByteBuffer) {
        val inbound = inboundChannel ?: return
        if (isClosed) return

        repeat(16) {
            scratch.clear()
            val remote = try {
                outbound.receive(scratch) as? InetSocketAddress
            } catch (_: IOException) {
                return
            } ?: return

            val peer = clientUdpPeer ?: return@repeat
            lastActivityMs = System.currentTimeMillis()
            val len = scratch.position()
            scratch.flip()
            val payload = ByteArray(len)
            scratch.get(payload)

            val wrapped = Socks5Codec.buildUdpDatagram(
                srcAddr = remote.address,
                srcPort = remote.port,
                payload = payload,
                payloadOffset = 0,
                payloadLength = len
            )
            runCatching {
                inbound.send(ByteBuffer.wrap(wrapped), peer)
            }
        }
    }

    private fun createBoundOutboundUdpChannel(ipv6: Boolean): DatagramChannel {
        val ch = DatagramChannel.open()
        try {
            ch.configureBlocking(false)
            binder.bindUdpChannel(ch, ipv6)
            if (!ch.socket().isBound) {
                ch.bind(null)
            }
            return ch
        } catch (e: Exception) {
            runCatching { ch.close() }
            throw IOException("Failed to create bound NIO UDP channel (ipv6=$ipv6): ${e.message}", e)
        }
    }

    private fun writeControlBytes(bytes: ByteArray) {
        val buf = ByteBuffer.wrap(bytes)
        try {
            controlChannel.write(buf)
        } catch (_: IOException) {
            closeOnSelector()
            return
        }
        if (buf.hasRemaining()) {
            val rem = ByteBuffer.allocate(buf.remaining())
            rem.put(buf)
            rem.flip()
            controlWritePending = rem
            val ck = controlKey
            if (ck != null && ck.isValid) {
                ck.interestOps(ck.interestOps() or SelectionKey.OP_WRITE)
            }
        }
    }

    private fun sendControlErrorAndClose(rep: Byte) {
        runCatching {
            controlChannel.write(ByteBuffer.wrap(Socks5Codec.buildReply(rep, null, 0)))
        }
        closeOnSelector()
    }
}
