package dev.pvk.pixelvpnkit.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import dev.pvk.pixelvpnkit.data.AppLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap

data class VpnSnapshot(
    val network: Network?,
    val interfaceName: String,
    val localIpv4: Inet4Address?,
    val localIpv6: Inet6Address?,
    val validated: Boolean,
    val detectedAtEpochMs: Long = System.currentTimeMillis()
) {
    fun sameBinding(other: VpnSnapshot?): Boolean =
        other != null && network == other.network && interfaceName == other.interfaceName &&
            localIpv4 == other.localIpv4 && localIpv6 == other.localIpv6

    fun allLocalIpStrings(): List<String> = listOfNotNull(
        localIpv4?.hostAddress,
        localIpv6?.hostAddress
    )
}

/**
 * Tracks active Android TRANSPORT_VPN networks via ConnectivityManager.
 * Explicitly removes NET_CAPABILITY_NOT_VPN so VPN networks are never filtered out.
 */
class VpnNetworkTracker(
    context: Context,
    private val onVpnLostCallback: (() -> Unit)? = null
) {
    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val tracked = ConcurrentHashMap<Network, TrackedEntry>()

    private val _currentVpn = MutableStateFlow<VpnSnapshot?>(null)
    val currentVpn: StateFlow<VpnSnapshot?> = _currentVpn.asStateFlow()

    @Volatile
    private var registered = false

    private data class TrackedEntry(
        val network: Network,
        val capabilities: NetworkCapabilities? = null,
        val linkProperties: LinkProperties? = null,
        val detectedAtMs: Long = System.currentTimeMillis()
    )

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
            val lp = runCatching { cm.getLinkProperties(network) }.getOrNull()
            tracked[network] = TrackedEntry(network, caps, lp)
            AppLog.i("VpnTracker", "VPN network available: net=$network iface=${lp?.interfaceName}")
            recomputeCurrent()
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            tracked.compute(network) { _, old ->
                (old ?: TrackedEntry(network)).copy(capabilities = networkCapabilities)
            }
            recomputeCurrent()
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            tracked.compute(network) { _, old ->
                (old ?: TrackedEntry(network)).copy(linkProperties = linkProperties)
            }
            recomputeCurrent()
        }

        override fun onLost(network: Network) {
            tracked.remove(network)
            AppLog.w("VpnTracker", "VPN network lost: net=$network remaining=${tracked.size}")
            val hadVpn = _currentVpn.value != null
            recomputeCurrent()
            if (hadVpn && _currentVpn.value == null) {
                onVpnLostCallback?.invoke()
            }
        }
    }

    fun start() {
        if (registered) return
        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(request, callback)
            registered = true
            seedExistingVpnNetworks()
            AppLog.i("VpnTracker", "Registered TRANSPORT_VPN NetworkCallback")
        } catch (e: Exception) {
            AppLog.e("VpnTracker", "Failed to register VPN NetworkCallback", e)
        }
    }

    fun stop() {
        if (!registered) return
        registered = false
        runCatching { cm.unregisterNetworkCallback(callback) }
        tracked.clear()
        _currentVpn.value = null
    }

    @Suppress("DEPRECATION")
    private fun seedExistingVpnNetworks() {
        runCatching {
            cm.allNetworks.forEach { net ->
                val caps = cm.getNetworkCapabilities(net)
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    val lp = cm.getLinkProperties(net)
                    tracked[net] = TrackedEntry(net, caps, lp)
                }
            }
            recomputeCurrent()
        }
    }

    private fun recomputeCurrent() {
        val best = tracked.values
            .filter { entry ->
                entry.capabilities?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != false
            }
            .maxByOrNull { it.detectedAtMs }

        if (best == null) {
            _currentVpn.value = null
            return
        }

        val lp = best.linkProperties ?: runCatching { cm.getLinkProperties(best.network) }.getOrNull()
        val iface = lp?.interfaceName ?: findFallbackTunInterfaceName()
        var v4: Inet4Address? = null
        var v6: Inet6Address? = null

        lp?.linkAddresses?.forEach { la ->
            val addr = la.address
            if (addr is Inet4Address && !addr.isLoopbackAddress && v4 == null) {
                v4 = addr
            } else if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress && v6 == null) {
                v6 = addr
            }
        }

        if (v4 == null && v6 == null && iface.isNotEmpty()) {
            val fallback = readInterfaceAddresses(iface)
            v4 = fallback.first
            v6 = fallback.second
        }

        val validated = best.capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) ?: false
        _currentVpn.value = VpnSnapshot(
            network = best.network,
            interfaceName = iface,
            localIpv4 = v4,
            localIpv6 = v6,
            validated = validated,
            detectedAtEpochMs = best.detectedAtMs
        )
    }

    companion object {
        fun findFallbackTunInterfaceName(): String {
            return runCatching {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return ""
                while (ifaces.hasMoreElements()) {
                    val nif = ifaces.nextElement()
                    if (nif.isUp && (nif.name.startsWith("tun") || nif.name.startsWith("ipsec"))) {
                        return nif.name
                    }
                }
                ""
            }.getOrDefault("")
        }

        fun readInterfaceAddresses(ifaceName: String): Pair<Inet4Address?, Inet6Address?> {
            var v4: Inet4Address? = null
            var v6: Inet6Address? = null
            runCatching {
                val nif = NetworkInterface.getByName(ifaceName) ?: return Pair(null, null)
                val addrs = nif.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr: InetAddress = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && v4 == null) {
                        v4 = addr
                    } else if (addr is Inet6Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress && v6 == null) {
                        v6 = addr
                    }
                }
            }
            return Pair(v4, v6)
        }
    }
}
