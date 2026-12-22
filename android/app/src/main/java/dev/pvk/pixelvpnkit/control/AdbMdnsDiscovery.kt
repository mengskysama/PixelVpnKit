package dev.pvk.pixelvpnkit.control

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import dev.pvk.pixelvpnkit.data.AppLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.Executors

data class AdbEndpoint(
    val host: String,
    val port: Int,
    val serviceName: String = "",
    val discoveredAtMs: Long = System.currentTimeMillis()
)

/**
 * Discovers local Android 11+ Wireless Debugging mDNS services:
 * - _adb-tls-connect._tcp. (active wireless ADB TLS port)
 * - _adb-tls-pairing._tcp. (temporary pairing code port)
 */
class AdbMdnsDiscovery(context: Context) {

    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val resolveExecutor = Executors.newSingleThreadExecutor()

    private val _connectEndpoint = MutableStateFlow<AdbEndpoint?>(null)
    val connectEndpoint: StateFlow<AdbEndpoint?> = _connectEndpoint.asStateFlow()

    private val _pairingEndpoint = MutableStateFlow<AdbEndpoint?>(null)
    val pairingEndpoint: StateFlow<AdbEndpoint?> = _pairingEndpoint.asStateFlow()

    @Volatile
    private var connectRunning = false
    @Volatile
    private var pairingRunning = false
    @Volatile
    private var lastConnectRestartMs = 0L

    private var connectListener: NsdManager.DiscoveryListener? = null
    private var pairingListener: NsdManager.DiscoveryListener? = null

    fun startConnectDiscovery() {
        if (connectRunning) return
        val listener = createListener(isPairing = false)
        connectListener = listener
        runCatching {
            nsdManager.discoverServices(SERVICE_CONNECT, NsdManager.PROTOCOL_DNS_SD, listener)
            connectRunning = true
        }.onFailure {
            AppLog.w("AdbMdns", "Failed to start connect discovery: ${it.message}")
        }
    }

    fun restartConnectDiscovery() {
        val now = System.currentTimeMillis()
        if (connectRunning && now - lastConnectRestartMs < 3_000L) return
        lastConnectRestartMs = now
        if (connectRunning) {
            connectRunning = false
            connectListener?.let { l -> runCatching { nsdManager.stopServiceDiscovery(l) } }
            connectListener = null
        }
        startConnectDiscovery()
    }

    fun startPairingDiscovery() {
        if (pairingRunning) return
        val listener = createListener(isPairing = true)
        pairingListener = listener
        runCatching {
            nsdManager.discoverServices(SERVICE_PAIRING, NsdManager.PROTOCOL_DNS_SD, listener)
            pairingRunning = true
        }.onFailure {
            AppLog.w("AdbMdns", "Failed to start pairing discovery: ${it.message}")
        }
    }

    fun stopPairingDiscovery() {
        if (!pairingRunning) return
        pairingRunning = false
        pairingListener?.let { l -> runCatching { nsdManager.stopServiceDiscovery(l) } }
        pairingListener = null
    }

    fun stopAll() {
        stopPairingDiscovery()
        if (connectRunning) {
            connectRunning = false
            connectListener?.let { l -> runCatching { nsdManager.stopServiceDiscovery(l) } }
            connectListener = null
        }
    }

    private fun createListener(isPairing: Boolean): NsdManager.DiscoveryListener {
        val label = if (isPairing) "pairing" else "connect"
        return object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {
                AppLog.i("AdbMdns", "Discovery started ($label)")
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                resolveServiceCompat(serviceInfo, isPairing)
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                val flow = if (isPairing) _pairingEndpoint else _connectEndpoint
                if (flow.value?.serviceName == serviceInfo.serviceName) {
                    flow.value = null
                    AppLog.i("AdbMdns", "Service lost ($label): ${serviceInfo.serviceName}")
                }
            }

            override fun onDiscoveryStopped(serviceType: String) = Unit

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                AppLog.w("AdbMdns", "Start discovery failed ($label): err=$errorCode")
                if (isPairing) pairingRunning = false else connectRunning = false
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) = Unit
        }
    }

    private fun resolveServiceCompat(serviceInfo: NsdServiceInfo, isPairing: Boolean) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching {
                nsdManager.registerServiceInfoCallback(
                    serviceInfo,
                    resolveExecutor,
                    object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) = Unit
                        override fun onServiceUpdated(updated: NsdServiceInfo) {
                            handleResolved(updated, isPairing)
                            runCatching { nsdManager.unregisterServiceInfoCallback(this) }
                        }
                        override fun onServiceLost() = Unit
                        override fun onServiceInfoCallbackUnregistered() = Unit
                    }
                )
            }
        } else {
            @Suppress("DEPRECATION")
            runCatching {
                nsdManager.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) = Unit
                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        handleResolved(resolved, isPairing)
                    }
                })
            }
        }
    }

    private fun handleResolved(info: NsdServiceInfo, isPairing: Boolean) {
        val port = info.port
        if (port <= 0) return

        val hosts: List<InetAddress> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            info.hostAddresses
        } else {
            @Suppress("DEPRECATION")
            listOfNotNull(info.host)
        }

        // Only accept services belonging to THIS device (match local Wi-Fi/LAN IP or loopback)
        val localIps = collectLocalDeviceIps()
        val matched = hosts.firstOrNull { addr ->
            val ip = addr.hostAddress
            addr.isLoopbackAddress || (ip != null && localIps.contains(ip))
        } ?: return

        val hostStr = if (matched is Inet4Address) matched.hostAddress ?: "127.0.0.1" else "127.0.0.1"
        val ep = AdbEndpoint(host = hostStr, port = port, serviceName = info.serviceName)
        if (isPairing) {
            _pairingEndpoint.value = ep
            AppLog.i("AdbMdns", "Discovered local pairing port: ${ep.host}:${ep.port}")
        } else {
            _connectEndpoint.value = ep
            AppLog.i("AdbMdns", "Discovered local connect port: ${ep.host}:${ep.port}")
        }
    }

    private fun collectLocalDeviceIps(): Set<String> {
        val set = mutableSetOf("127.0.0.1", "::1")
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces() ?: return set
            while (ifaces.hasMoreElements()) {
                val nif = ifaces.nextElement()
                if (!nif.isUp) continue
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    addrs.nextElement().hostAddress?.let { set.add(it.substringBefore('%')) }
                }
            }
        }
        return set
    }

    companion object {
        const val SERVICE_CONNECT = "_adb-tls-connect._tcp."
        const val SERVICE_PAIRING = "_adb-tls-pairing._tcp."
    }
}
