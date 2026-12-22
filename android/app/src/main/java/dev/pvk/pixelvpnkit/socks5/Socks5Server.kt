package dev.pvk.pixelvpnkit.socks5

import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.DEFAULT_SOCKS5_USERNAME
import dev.pvk.pixelvpnkit.data.generateSocks5Password
import dev.pvk.pixelvpnkit.vpn.HostResolver
import dev.pvk.pixelvpnkit.vpn.OutboundSocketBinder
import dev.pvk.pixelvpnkit.vpn.VpnOutboundGate
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExecutorCoroutineDispatcher
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

data class Socks5ServerConfig(
    val listenHost: String = "0.0.0.0",
    val listenPort: Int = 10808,
    val authEnabled: Boolean = true,
    val username: String = DEFAULT_SOCKS5_USERNAME,
    val password: String = generateSocks5Password(),
    val tcpIdleTimeoutMs: Long = 600_000L,
    val udpIdleTimeoutMs: Long = 60_000L,
    val maxActiveSessions: Int = 1024,
    val workerCount: Int = 4
)

/**
 * High-concurrency pure Kotlin sharded Java NIO (Selector) RFC 1928 / RFC 1929 SOCKS5 Server:
 * - Android's libcore Selector.open() uses PollSelectorImpl (O(N) ppoll), so sharding connections
 *   across a small fixed set of NIO worker selectors (default 4) cuts per-wakeup ppoll FD scans
 *   by ~4x while keeping zero per-connection threads.
 * - Dedicated blocking acceptor thread sleeps in kernel with 0% idle CPU and dispatches each
 *   accepted socket to the least-loaded NIO worker.
 * - Only async domain DNS lookups are offloaded to a small dedicated daemon executor.
 * - Preserves strict fail-closed VPN gate and SessionRegistry kill-switch semantics.
 */
class Socks5Server(
    private val config: Socks5ServerConfig,
    private val vpnGate: VpnOutboundGate,
    val sessionRegistry: SessionRegistry,
    private val scope: CoroutineScope,
    private val onStatsChanged: ((totalHandled: Long, totalRejectedByGate: Long) -> Unit)? = null
) {
    private val totalHandled = AtomicLong(0)
    private val totalRejectedByGate = AtomicLong(0)
    private val running = AtomicBoolean(false)

    @Volatile
    private var serverChannel: ServerSocketChannel? = null

    @Volatile
    private var acceptThread: Thread? = null

    @Volatile
    private var workers: List<NioWorker> = emptyList()

    @Volatile
    private var dnsExecutor: ExecutorService? = null

    @Volatile
    private var dnsDispatcher: ExecutorCoroutineDispatcher? = null

    private val rrIndex = AtomicInteger(0)

    val boundPort: Int
        get() = serverChannel?.socket()?.localPort ?: -1

    val isRunning: Boolean
        get() = running.get() && serverChannel?.isOpen == true

    fun start() {
        if (!running.compareAndSet(false, true)) return

        val numWorkers = config.workerCount.coerceIn(1, MAX_WORKERS)
        val createdWorkers = ArrayList<NioWorker>(numWorkers)
        val ssc = ServerSocketChannel.open()
        try {
            ssc.configureBlocking(true)
            ssc.socket().reuseAddress = true
            ssc.bind(InetSocketAddress(InetAddress.getByName(config.listenHost), config.listenPort), 512)
            for (i in 1..numWorkers) {
                createdWorkers.add(NioWorker(index = i, server = this, selector = Selector.open()))
            }
        } catch (e: Exception) {
            running.set(false)
            runCatching { ssc.close() }
            for (w in createdWorkers) {
                runCatching { w.selector.close() }
            }
            throw e
        }

        val dnsPoolIdx = AtomicInteger(1)
        val dnsPool = Executors.newFixedThreadPool(DNS_WORKER_THREADS) { r ->
            Thread(r, "Socks5-DNS-${dnsPoolIdx.getAndIncrement()}").apply { isDaemon = true }
        }

        serverChannel = ssc
        workers = createdWorkers
        dnsExecutor = dnsPool
        dnsDispatcher = dnsPool.asCoroutineDispatcher()

        AppLog.i(
            "Socks5",
            "Listening (NIO x$numWorkers) on ${config.listenHost}:${ssc.socket().localPort} (auth=${config.authEnabled})"
        )

        for (w in createdWorkers) {
            w.start()
        }

        val accThread = Thread({ runAcceptLoop(ssc) }, "Socks5-Accept").apply {
            isDaemon = true
        }
        acceptThread = accThread
        accThread.start()
    }

    fun stop() {
        val wasRunning = running.getAndSet(false)
        if (!wasRunning && serverChannel == null && workers.isEmpty()) {
            return
        }
        runCatching { serverChannel?.close() }
        serverChannel = null

        val acc = acceptThread
        acceptThread = null
        if (acc != null && Thread.currentThread() !== acc) {
            runCatching { acc.join(2_000L) }
        }

        sessionRegistry.killAll("socks5_server_stopped")

        val currentWorkers = workers
        workers = emptyList()
        for (w in currentWorkers) {
            w.signalStop()
        }
        for (w in currentWorkers) {
            w.joinAndClose()
        }

        runCatching { dnsDispatcher?.close() }
        dnsDispatcher = null
        runCatching { dnsExecutor?.shutdownNow() }
        dnsExecutor = null
        AppLog.i("Socks5", "Stopped NIO SOCKS5 server")
    }

    internal fun recordHandled() {
        val handled = totalHandled.incrementAndGet()
        onStatsChanged?.invoke(handled, totalRejectedByGate.get())
    }

    internal fun recordGateRejected() {
        val rej = totalRejectedByGate.incrementAndGet()
        onStatsChanged?.invoke(totalHandled.get(), rej)
    }

    internal fun resolveAsync(
        worker: NioWorker,
        generation: Long,
        resolver: HostResolver,
        host: String,
        onResultOnSelector: (InetAddress?, Throwable?) -> Unit
    ) {
        val dispatcher = dnsDispatcher
        if (dispatcher == null || dnsExecutor?.isShutdown == true || !running.get()) {
            worker.postTask { onResultOnSelector(null, IllegalStateException("SOCKS5 server stopping")) }
            return
        }
        scope.launch(dispatcher) {
            if (generation != sessionRegistry.generation || !running.get()) return@launch
            try {
                val ip = resolver.resolve(host).firstOrNull()
                worker.postTask { onResultOnSelector(ip, null) }
            } catch (e: Throwable) {
                worker.postTask { onResultOnSelector(null, e) }
            }
        }
    }

    private fun runAcceptLoop(ssc: ServerSocketChannel) {
        try {
            while (running.get() && ssc.isOpen) {
                val client = try {
                    ssc.accept()
                } catch (_: Exception) {
                    if (!running.get() || !ssc.isOpen) break
                    continue
                } ?: continue

                val activeWorkers = workers
                if (!running.get() || activeWorkers.isEmpty()) {
                    runCatching { client.close() }
                    break
                }

                var totalActive = 0
                for (w in activeWorkers) {
                    totalActive += w.approxSessionCount()
                }
                if (totalActive >= config.maxActiveSessions) {
                    runCatching { client.close() }
                    continue
                }

                val target = pickWorker(activeWorkers)
                target.acceptClient(client)
            }
        } catch (e: Exception) {
            if (running.get()) {
                AppLog.e("Socks5", "NIO accept loop terminated unexpectedly", e)
            }
        }
    }

    private fun pickWorker(activeWorkers: List<NioWorker>): NioWorker {
        val size = activeWorkers.size
        if (size == 1) return activeWorkers[0]
        val start = Math.floorMod(rrIndex.getAndIncrement(), size)
        var best = activeWorkers[start]
        var bestCount = best.approxSessionCount()
        for (offset in 1 until size) {
            val candidate = activeWorkers[(start + offset) % size]
            val c = candidate.approxSessionCount()
            if (c < bestCount) {
                best = candidate
                bestCount = c
            }
        }
        return best
    }

    internal inner class NioWorker(
        private val index: Int,
        private val server: Socks5Server,
        val selector: Selector
    ) {
        private val pendingTasks = ConcurrentLinkedQueue<Runnable>()
        private val wakeupPending = AtomicBoolean(false)
        private val tcpSessions: MutableSet<NioTcpSession> = Collections.newSetFromMap(IdentityHashMap())
        private val udpSessions: MutableSet<NioUdpSession> = Collections.newSetFromMap(IdentityHashMap())
        private val sessionCount = AtomicInteger(0)

        // Single-threaded pool of reusable 64KB DirectByteBuffers for TCP backpressure pending buffers.
        // Eliminates heap->temp-DirectByteBuffer copies in IOUtil.write() without native Cleaner churn.
        private val directPool = ArrayDeque<ByteBuffer>(MAX_POOLED_DIRECT_BUFFERS)
        private var allocatedDirectBuffers = 0

        // Single-threaded cached wall-clock updated at sweep cadence (~1 Hz in prod)
        // so hot-path TCP relay activity tracking costs 1 memory store and 0 gettimeofday syscalls.
        var approxNowMs: Long = System.currentTimeMillis()

        @Volatile
        private var thread: Thread? = null

        fun approxSessionCount(): Int = sessionCount.get()

        fun start() {
            val t = Thread({ runSelectorLoop() }, "Socks5-NIO-$index").apply {
                isDaemon = true
            }
            thread = t
            t.start()
        }

        fun signalStop() {
            runCatching { selector.wakeup() }
        }

        fun joinAndClose() {
            val t = thread
            thread = null
            if (t != null && Thread.currentThread() !== t) {
                runCatching { t.join(2_000L) }
            }
            runCatching { selector.close() }
        }

        fun postTask(task: () -> Unit) {
            pendingTasks.offer(Runnable(task))
            if (wakeupPending.compareAndSet(false, true)) {
                runCatching { selector.wakeup() }
            }
        }

        fun acceptClient(client: SocketChannel) {
            sessionCount.incrementAndGet()
            postTask {
                if (!running.get() || !selector.isOpen) {
                    sessionCount.decrementAndGet()
                    runCatching { client.close() }
                    return@postTask
                }
                val session = NioTcpSession(
                    server = server,
                    worker = this,
                    config = config,
                    vpnGate = vpnGate,
                    registry = sessionRegistry,
                    clientChannel = client
                )
                tcpSessions.add(session)
                session.startOnSelector()
            }
        }

        fun onTcpSessionRemoved(session: NioTcpSession) {
            if (tcpSessions.remove(session)) {
                sessionCount.decrementAndGet()
            }
        }

        fun onUdpSessionRemoved(session: NioUdpSession) {
            if (udpSessions.remove(session)) {
                sessionCount.decrementAndGet()
            }
        }

        fun startUdpSessionOnSelector(
            controlChannel: SocketChannel,
            generation: Long,
            controlKey: SelectionKey?,
            declaredClientAddr: SocksAddress,
            declaredClientPort: Int,
            binder: OutboundSocketBinder,
            resolver: HostResolver
        ) {
            if (!selector.isOpen || !running.get()) {
                runCatching { controlChannel.close() }
                return
            }
            val udp = NioUdpSession(
                server = server,
                worker = this,
                controlChannel = controlChannel,
                generation = generation,
                vpnGate = vpnGate,
                controlKey = controlKey,
                declaredClientAddr = declaredClientAddr,
                declaredClientPort = declaredClientPort,
                binder = binder,
                resolver = resolver,
                registry = sessionRegistry,
                idleTimeoutMs = config.udpIdleTimeoutMs
            )
            udpSessions.add(udp)
            sessionCount.incrementAndGet()
            if (!udp.startOnSelector()) {
                if (udpSessions.remove(udp)) {
                    sessionCount.decrementAndGet()
                }
            }
        }

        fun acquireDirectBuffer(minBytes: Int): ByteBuffer {
            if (minBytes <= RELAY_SCRATCH_SIZE) {
                val pooled = directPool.removeFirstOrNull()
                if (pooled != null) {
                    pooled.clear()
                    return pooled
                }
                if (allocatedDirectBuffers < MAX_POOLED_DIRECT_BUFFERS) {
                    allocatedDirectBuffers++
                    return ByteBuffer.allocateDirect(RELAY_SCRATCH_SIZE)
                }
            }
            return ByteBuffer.allocate(minBytes)
        }

        fun releaseDirectBuffer(buf: ByteBuffer?) {
            if (buf == null) return
            if (buf.isDirect && buf.capacity() == RELAY_SCRATCH_SIZE && directPool.size < MAX_POOLED_DIRECT_BUFFERS) {
                buf.clear()
                directPool.addLast(buf)
            }
        }

        private fun runSelectorLoop() {
            val scratch = ByteBuffer.allocateDirect(RELAY_SCRATCH_SIZE)
            val sweepIntervalMs = computeSweepIntervalMs()
            var lastSweepMs = System.currentTimeMillis()
            approxNowMs = lastSweepMs
            var loopTicks = 0

            try {
                while (running.get() && selector.isOpen) {
                    drainPendingTasks()
                    if (!running.get()) break

                    // Race-free wakeup barrier: clear flag before re-checking queue, then select.
                    wakeupPending.set(false)
                    if (pendingTasks.isNotEmpty()) {
                        continue
                    }

                    val selected = selector.select(sweepIntervalMs)
                    wakeupPending.set(false)

                    drainPendingTasks()
                    if (!running.get()) break

                    val selectedKeys = selector.selectedKeys()
                    if (selectedKeys.isNotEmpty()) {
                        for (key in selectedKeys) {
                            if (!key.isValid) continue
                            try {
                                val handler = key.attachment() as? NioChannelHandler ?: continue
                                if (key.isValid && key.isConnectable) {
                                    handler.onConnectable(key)
                                }
                                if (key.isValid && key.isReadable) {
                                    handler.onReadable(key, scratch)
                                }
                                if (key.isValid && key.isWritable) {
                                    handler.onWritable(key)
                                }
                            } catch (_: Exception) {
                                runCatching { key.cancel() }
                                runCatching { key.channel().close() }
                            }
                        }
                        selectedKeys.clear()
                    }

                    if (selected == 0 || (++loopTicks and 63) == 0) {
                        val now = System.currentTimeMillis()
                        approxNowMs = now
                        if (now - lastSweepMs >= sweepIntervalMs) {
                            lastSweepMs = now
                            sweepTimeouts(now)
                        }
                    }
                }
            } catch (e: Exception) {
                if (running.get()) {
                    AppLog.e("Socks5", "NIO worker-$index selector loop terminated unexpectedly", e)
                }
            } finally {
                // Drain any pending accept tasks so queued client sockets are closed cleanly
                drainPendingTasks()
                for (s in tcpSessions.toList()) {
                    runCatching { s.closeOnSelector() }
                }
                for (u in udpSessions.toList()) {
                    runCatching { u.closeOnSelector() }
                }
                tcpSessions.clear()
                udpSessions.clear()
                sessionCount.set(0)
                directPool.clear()
                runCatching { selector.close() }
            }
        }

        private fun drainPendingTasks() {
            while (true) {
                val task = pendingTasks.poll() ?: break
                runCatching { task.run() }
            }
        }

        private fun computeSweepIntervalMs(): Long {
            var interval = SWEEP_INTERVAL_MS
            if (config.tcpIdleTimeoutMs > 0L) {
                interval = minOf(interval, (config.tcpIdleTimeoutMs / 2L).coerceAtLeast(MIN_SWEEP_INTERVAL_MS))
            }
            if (config.udpIdleTimeoutMs > 0L) {
                interval = minOf(interval, (config.udpIdleTimeoutMs / 2L).coerceAtLeast(MIN_SWEEP_INTERVAL_MS))
            }
            return interval
        }

        private fun sweepTimeouts(nowMs: Long) {
            if (tcpSessions.isNotEmpty()) {
                for (s in tcpSessions.toList()) {
                    s.checkTimeout(nowMs)
                }
            }
            if (udpSessions.isNotEmpty()) {
                for (u in udpSessions.toList()) {
                    u.checkIdleTimeout(nowMs)
                }
            }
        }
    }

    companion object {
        internal const val RELAY_SCRATCH_SIZE = 64 * 1024
        private const val MAX_POOLED_DIRECT_BUFFERS = 16
        private const val SWEEP_INTERVAL_MS = 1_000L
        private const val MIN_SWEEP_INTERVAL_MS = 100L
        private const val DNS_WORKER_THREADS = 8
        private const val MAX_WORKERS = 8
    }
}
