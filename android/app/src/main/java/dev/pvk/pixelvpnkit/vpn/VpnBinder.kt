package dev.pvk.pixelvpnkit.vpn

import android.net.Network
import android.system.ErrnoException
import android.system.OsConstants
import dev.pvk.pixelvpnkit.data.AppLog
import java.io.IOException
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel

/**
 * Abstraction for strictly binding outbound sockets/channels to the active VPN network.
 * Implementations MUST fail closed (throw IOException) rather than leaving a socket unbound.
 */
interface OutboundSocketBinder {
    val effectiveMode: String
    fun bindTcpSocket(socket: Socket, targetAddress: InetAddress)
    fun bindUdpSocket(socket: DatagramSocket, ipv6: Boolean)

    fun bindTcpChannel(channel: SocketChannel, targetAddress: InetAddress) {
        bindTcpSocket(channel.socket(), targetAddress)
    }

    fun bindUdpChannel(channel: DatagramChannel, ipv6: Boolean) {
        bindUdpSocket(channel.socket(), ipv6)
    }
}

/**
 * Unbound system-default outbound binder used ONLY when strictVpnBinding is explicitly disabled.
 * Sockets follow Android's active default routing table (VPN when up, default network when down).
 */
object SystemDefaultBinder : OutboundSocketBinder {
    override val effectiveMode: String = "SYSTEM_DEFAULT"
    override fun bindTcpSocket(socket: Socket, targetAddress: InetAddress) = Unit
    override fun bindUdpSocket(socket: DatagramSocket, ipv6: Boolean) = Unit
    override fun bindTcpChannel(channel: SocketChannel, targetAddress: InetAddress) = Unit
    override fun bindUdpChannel(channel: DatagramChannel, ipv6: Boolean) = Unit
}

/**
 * Provides the currently verified VPN socket binder, or null when fail-closed gate is shut.
 */
data class OutboundRoute(val binder: OutboundSocketBinder, val resolver: HostResolver)

interface VpnOutboundGate {
    fun currentRoute(): OutboundRoute? {
        val binder = currentBinder() ?: return null
        return OutboundRoute(binder, currentDnsResolver() ?: return null)
    }

    fun currentBinder(): OutboundSocketBinder?
    fun currentDnsResolver(): HostResolver?
}

/** Prefer explicit network binding. Source-IP binding is a compatibility fallback for permission errors. */
class AndroidVpnBinder(
    val snapshot: VpnSnapshot
) : OutboundSocketBinder {

    @Volatile
    private var downgradedToLocalIp = snapshot.network == null

    override val effectiveMode: String
        get() = if (downgradedToLocalIp) {
            "LOCAL_IP(${snapshot.interfaceName.ifEmpty { "vpn" }})"
        } else {
            "BIND_NETWORK"
        }

    override fun bindTcpSocket(socket: Socket, targetAddress: InetAddress) =
        bind(targetAddress is Inet6Address, { it.bindSocket(socket) }, { socket.bind(it) })

    override fun bindUdpSocket(socket: DatagramSocket, ipv6: Boolean) =
        bind(ipv6, { it.bindSocket(socket) }, { socket.bind(it) })

    override fun bindTcpChannel(channel: SocketChannel, targetAddress: InetAddress) =
        bind(targetAddress is Inet6Address, { it.bindSocket(channel.socket()) }, { channel.bind(it) })

    override fun bindUdpChannel(channel: DatagramChannel, ipv6: Boolean) =
        bind(ipv6, { it.bindSocket(channel.socket()) }, { channel.bind(it) })

    private inline fun bind(ipv6: Boolean, byNetwork: (Network) -> Unit, byAddress: (InetSocketAddress) -> Unit) {
        val network = snapshot.network
        if (!downgradedToLocalIp && network != null) {
            try {
                byNetwork(network)
                return
            } catch (e: Exception) {
                val denied = generateSequence<Throwable>(e) { it.cause }.any {
                    it is SecurityException ||
                        (it is ErrnoException && (it.errno == OsConstants.EPERM || it.errno == OsConstants.EACCES))
                }
                if (!denied) throw e
                downgradedToLocalIp = true
                AppLog.w("VpnBinder", "Network binding denied, using VPN local IP: ${e.message}")
            }
        }
        val ip = (if (ipv6) snapshot.localIpv6 else snapshot.localIpv4)
            ?: throw IOException("No ${if (ipv6) "IPv6" else "IPv4"} address on VPN interface '${snapshot.interfaceName}'")
        byAddress(InetSocketAddress(ip, 0))
    }
}
