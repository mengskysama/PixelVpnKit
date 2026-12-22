package dev.pvk.pixelvpnkit.control

import android.content.SharedPreferences
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

enum class ProxyStatus { UNKNOWN, INACTIVE, APPLIED, CONFLICT }

internal interface ProxyOwnership {
    var port: Int
}

internal class StoredProxyOwnership(private val prefs: SharedPreferences) : ProxyOwnership {
    override var port: Int
        get() = prefs.getInt("owned_loopback_port", 0)
        set(value) {
            // Journal ownership before ADB can change persistent system settings.
            check(prefs.edit().putInt("owned_loopback_port", value).commit())
        }
}

internal interface ProxySettings {
    /** null means unreadable. An empty set means that no global proxy is configured. */
    suspend fun read(): Set<String>?
    suspend fun set(port: Int): Boolean
    suspend fun clear(port: Int): Boolean
}

/**
 * Only take over an empty configuration. Never replace a user's proxy, PAC or exclusion list.
 * Keep the journal until readback confirms release, even after a timeout or process restart.
 */
internal class GlobalProxyManager(
    private val ownership: ProxyOwnership,
    private val settings: ProxySettings
) {
    private val mutex = Mutex()

    suspend fun readStatus(port: Int): ProxyStatus = mutex.withLock {
        statusOf(settings.read(), port)
    }

    suspend fun setEnabled(port: Int, enabled: Boolean): ProxyStatus = mutex.withLock {
        val current = statusOf(settings.read(), port)
        if (enabled && current == ProxyStatus.INACTIVE) {
            ownership.port = port
            settings.set(port)
        } else if (!enabled && current == ProxyStatus.APPLIED) {
            // An explicit off action may remove a matching proxy from a previous installation.
            settings.clear(port)
        } else {
            return@withLock current
        }
        val after = settings.read()
        if (after != null && ownership.port == port && "127.0.0.1:$port" !in after) ownership.port = 0
        statusOf(after, port)
    }

    suspend fun releaseOwned(): Boolean = mutex.withLock {
        val port = ownership.port
        if (port == 0) return@withLock true
        val target = "127.0.0.1:$port"
        val current = settings.read() ?: return@withLock false
        if (target in current) {
            if (current != setOf(target)) return@withLock false
            settings.clear(port)
            val after = settings.read() ?: return@withLock false
            if (target in after) return@withLock false
        }
        ownership.port = 0
        true
    }

    private fun statusOf(entries: Set<String>?, port: Int): ProxyStatus = when {
        entries == null -> ProxyStatus.UNKNOWN
        entries.isEmpty() -> ProxyStatus.INACTIVE
        entries == setOf("127.0.0.1:$port") -> ProxyStatus.APPLIED
        else -> ProxyStatus.CONFLICT
    }
}
