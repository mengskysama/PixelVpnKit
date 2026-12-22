package dev.pvk.pixelvpnkit.service

import android.content.Context
import android.database.ContentObserver
import dev.pvk.pixelvpnkit.control.AdbProxySettings
import dev.pvk.pixelvpnkit.control.GlobalProxyManager
import dev.pvk.pixelvpnkit.control.NativeWifiAdbClient
import dev.pvk.pixelvpnkit.control.ProxyStatus
import dev.pvk.pixelvpnkit.control.StoredProxyOwnership
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.RuntimeStateStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.atomic.AtomicLong

/** Observe the system setting independently of the local HTTP proxy's lifetime. */
internal class ProxyCoordinator(private val context: Context) {
    private val adb = NativeWifiAdbClient.getInstance(context)
    private val ownership = StoredProxyOwnership(context.getSharedPreferences("proxy_ownership", Context.MODE_PRIVATE))
    private val settings = AdbProxySettings(context.contentResolver, adb)
    private val manager = GlobalProxyManager(ownership, settings)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val wake = Channel<Unit>(Channel.CONFLATED)
    private val lock = Mutex()
    private val releaseRequested = AtomicLong(if (ownership.port != 0) 1L else 0L)
    private val releaseCompleted = MutableStateFlow(0L)
    @Volatile private var listenerAvailable = false

    init {
        val observer = object : ContentObserver(null) {
            override fun onChange(selfChange: Boolean) = refresh()
        }
        runCatching { settings.observe(observer) }
            .onFailure { AppLog.w("Proxy", "Cannot observe global proxy: ${it.message}") }
        scope.launch {
            combine(adb.wifiConnected, adb.mdns.connectEndpoint) { wifi, endpoint -> wifi to endpoint }
                .collect { refresh() }
        }
        scope.launch {
            while (isActive) {
                val pending = lock.withLock {
                    val request = releaseRequested.get()
                    val released = request == releaseCompleted.value || attempt(false) { manager.releaseOwned() }
                    if (released) releaseCompleted.value = request
                    val status = attempt(ProxyStatus.UNKNOWN) { manager.readStatus(localPort()) }
                    RuntimeStateStore.update {
                        it.copy(proxyStatus = status, proxyCleanupPending = !released)
                    }
                    !released
                }
                withTimeoutOrNull(if (pending) 30_000L else 60_000L) { wake.receive() }
            }
        }
    }

    fun refresh() {
        wake.trySend(Unit)
    }

    fun setListenerAvailable(available: Boolean) {
        listenerAvailable = available
    }

    fun setEnabled(enabled: Boolean) = scope.async {
        lock.withLock {
            if (enabled && (!listenerAvailable || releaseRequested.get() != releaseCompleted.value)) {
                return@withLock false
            }
            RuntimeStateStore.update { it.copy(proxyChangeInProgress = true) }
            try {
                val port = localPort()
                val status = attempt(ProxyStatus.UNKNOWN) { manager.setEnabled(port, enabled) }
                RuntimeStateStore.update { it.copy(proxyStatus = status) }
                status == if (enabled) ProxyStatus.APPLIED else ProxyStatus.INACTIVE
            } finally {
                RuntimeStateStore.update { it.copy(proxyChangeInProgress = false) }
                refresh()
            }
        }
    }

    fun requestRelease(): Long {
        listenerAvailable = false
        val version = releaseRequested.incrementAndGet()
        refresh()
        return version
    }

    suspend fun release() {
        val version = requestRelease()
        withTimeoutOrNull(3_000) { releaseCompleted.first { it >= version } }
    }

    private fun localPort() = AppConfig.load(context).handshakeLocalPort

    private suspend fun <T> attempt(fallback: T, block: suspend () -> T): T {
        return try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLog.w("Proxy", "Cannot sync global proxy: ${e.message}")
            fallback
        }
    }
}
