package dev.pvk.pixelvpnkit.socks5

import dev.pvk.pixelvpnkit.data.AppLog
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

enum class SessionType { TCP, UDP }

class TrackedSession(
    val type: SessionType,
    private val closeAction: () -> Unit
) : Closeable {
    private val closed = AtomicBoolean()
    override fun close() {
        if (closed.compareAndSet(false, true)) runCatching { closeAction() }
    }
}

/** Register before dialing. Invalidating a generation also rejects late DNS/UDP handoffs. */
class SessionRegistry(
    private val onCountsChanged: ((tcp: Int, udp: Int) -> Unit)? = null
) {
    private val sessions = mutableSetOf<TrackedSession>()

    @Volatile var generation = 0L
        private set
    @Volatile var activeTcp = 0
        private set
    @Volatile var activeUdp = 0
        private set

    @Synchronized
    fun register(type: SessionType, closeAction: () -> Unit): TrackedSession {
        val session = TrackedSession(type, closeAction)
        sessions.add(session)
        if (type == SessionType.TCP) activeTcp++ else activeUdp++
        onCountsChanged?.invoke(activeTcp, activeUdp)
        return session
    }

    @Synchronized
    fun registerIfCurrent(expected: Long, type: SessionType, closeAction: () -> Unit): TrackedSession? =
        if (expected == generation) register(type, closeAction) else null

    fun unregister(session: TrackedSession) {
        synchronized(this) {
            if (sessions.remove(session)) {
                if (session.type == SessionType.TCP) activeTcp-- else activeUdp--
                onCountsChanged?.invoke(activeTcp, activeUdp)
            }
        }
        session.close()
    }

    fun killAll(reason: String): Int {
        val snapshot = synchronized(this) {
            generation++
            if (sessions.isEmpty()) return 0
            val retired = sessions.toList()
            sessions.clear()
            activeTcp = 0
            activeUdp = 0
            onCountsChanged?.invoke(0, 0)
            retired
        }
        snapshot.forEach { it.close() }
        AppLog.w("SessionRegistry", "Closed ${snapshot.size} sessions ($reason)")
        return snapshot.size
    }
}
