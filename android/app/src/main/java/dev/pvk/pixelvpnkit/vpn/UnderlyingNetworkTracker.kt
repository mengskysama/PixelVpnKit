package dev.pvk.pixelvpnkit.vpn

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import dev.pvk.pixelvpnkit.data.AppLog
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.ConcurrentHashMap

/**
 * Tracks the active physical non-VPN underlying network (preferring Ethernet -> Wi-Fi -> Cellular,
 * matching Android's ConnectivityService priority) so the local handshake split proxy can reach
 * the remote upstream proxy directly over the physical interface even while Google VPN (ipsecXX)
 * is active, preventing Rekey routing loops.
 */
class UnderlyingNetworkTracker(context: Context) {
    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val tracked = ConcurrentHashMap<Network, NetworkCapabilities>()

    private val _currentNetwork = MutableStateFlow<Network?>(null)
    val currentNetwork: StateFlow<Network?> = _currentNetwork.asStateFlow()

    @Volatile
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
            if (caps != null && isPhysicalCandidate(caps)) {
                tracked[network] = caps
                recompute()
            }
        }

        override fun onCapabilitiesChanged(network: Network, networkCapabilities: NetworkCapabilities) {
            if (isPhysicalCandidate(networkCapabilities)) {
                tracked[network] = networkCapabilities
            } else {
                tracked.remove(network)
            }
            recompute()
        }

        override fun onLost(network: Network) {
            tracked.remove(network)
            recompute()
        }
    }

    fun start() {
        if (registered) return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        try {
            cm.registerNetworkCallback(req, callback)
            registered = true
            seedExisting()
        } catch (e: Exception) {
            AppLog.w("UnderlyingNet", "Failed to register underlying network callback: ${e.message}")
        }
    }

    fun stop() {
        if (!registered) return
        registered = false
        runCatching { cm.unregisterNetworkCallback(callback) }
        tracked.clear()
        _currentNetwork.value = null
    }

    @Suppress("DEPRECATION")
    private fun seedExisting() {
        runCatching {
            cm.allNetworks.forEach { net ->
                val caps = cm.getNetworkCapabilities(net)
                if (caps != null && isPhysicalCandidate(caps)) {
                    tracked[net] = caps
                }
            }
            recompute()
        }
    }

    private fun recompute() {
        val best = tracked.entries
            .maxByOrNull { (_, caps) -> priorityScore(caps) }
            ?.key
        _currentNetwork.value = best
    }

    companion object {
        private fun isPhysicalCandidate(caps: NetworkCapabilities): Boolean {
            return !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        }

        private fun priorityScore(caps: NetworkCapabilities): Int {
            var score = when {
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 300
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 200
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 100
                else -> 50
            }
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                score += 10
            }
            return score
        }

        @Suppress("DEPRECATION")
        fun findCurrentPhysicalNetwork(context: Context): Network? {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            return runCatching {
                cm.allNetworks
                    .mapNotNull { net ->
                        val caps = cm.getNetworkCapabilities(net)
                        if (caps != null && isPhysicalCandidate(caps)) net to caps else null
                    }
                    .maxByOrNull { (_, caps) -> priorityScore(caps) }
                    ?.first
            }.getOrNull()
        }
    }
}
