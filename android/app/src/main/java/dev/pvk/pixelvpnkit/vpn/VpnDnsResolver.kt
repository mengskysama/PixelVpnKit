package dev.pvk.pixelvpnkit.vpn

import android.net.DnsResolver
import android.os.CancellationSignal
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

interface HostResolver {
    suspend fun resolve(host: String): List<InetAddress>
}

/**
 * Standard system DNS resolver used ONLY when strictVpnBinding is explicitly disabled.
 */
object SystemHostResolver : HostResolver {
    override suspend fun resolve(host: String): List<InetAddress> = withContext(Dispatchers.IO) {
        AndroidVpnDnsResolver.parseIpLiteralOrNull(host)?.let { return@withContext listOf(it) }
        val addrs = InetAddress.getAllByName(host).toList()
        if (addrs.isEmpty()) throw IOException("System DNS returned no addresses for $host")
        addrs.sortedBy { if (it is Inet4Address) 0 else 1 }
    }
}

/**
 * Zero-leak VPN DNS resolver:
 * - Never calls default system InetAddress.getByName() (which can leak over Wi-Fi ISP DNS).
 * - Uses Android DnsResolver.query(vpnNetwork, ...) as primary when BIND_NETWORK is active.
 * - Falls back to RFC 1035 UDP DNS over a VpnBinder-bound DatagramSocket (8.8.8.8 / 1.1.1.1).
 */
class AndroidVpnDnsResolver(
    private val snapshot: VpnSnapshot,
    private val binder: OutboundSocketBinder,
    private val dnsServers: List<InetAddress> = listOf(
        InetAddress.getByName("8.8.8.8"),
        InetAddress.getByName("1.1.1.1")
    )
) : HostResolver {

    private data class CacheEntry(val addrs: List<InetAddress>, val expiresAtMs: Long)

    private val cache = ConcurrentHashMap<String, CacheEntry>()
    private val rawUdpClient = RawUdpDnsClient(binder, dnsServers)

    override suspend fun resolve(host: String): List<InetAddress> {
        // Direct IP literal fast path (avoid DNS completely)
        parseIpLiteralOrNull(host)?.let { return listOf(it) }

        val key = host.lowercase()
        val now = System.currentTimeMillis()
        cache[key]?.let { entry ->
            if (entry.expiresAtMs > now && entry.addrs.isNotEmpty()) {
                return entry.addrs
            }
            cache.remove(key)
        }

        val resolved = if (snapshot.network != null) {
            try {
                queryAndroidDnsResolver(host)
            } catch (_: Exception) {
                rawUdpClient.resolve(host)
            }
        } else {
            rawUdpClient.resolve(host)
        }

        if (resolved.isEmpty()) {
            throw IOException("VPN DNS returned no records for $host")
        }

        if (cache.size > MAX_CACHE_ENTRIES) {
            cache.clear()
        }
        cache[key] = CacheEntry(resolved, now + CACHE_TTL_MS)
        return resolved
    }

    private suspend fun queryAndroidDnsResolver(host: String): List<InetAddress> {
        val network = snapshot.network ?: throw IOException("VPN network unavailable")
        return suspendCancellableCoroutine { cont ->
            val signal = CancellationSignal()
            cont.invokeOnCancellation { signal.cancel() }
            DnsResolver.getInstance().query(
                network,
                host,
                DnsResolver.FLAG_EMPTY,
                dnsExecutor,
                signal,
                object : DnsResolver.Callback<List<InetAddress>> {
                    override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                        if (!cont.isActive) return
                        // Prefer IPv4 first when IPv4 is available on VPN
                        val ordered = answer.sortedBy { if (it is Inet4Address) 0 else 1 }
                        if (ordered.isNotEmpty()) {
                            cont.resume(ordered)
                        } else {
                            cont.resumeWithException(IOException("Empty DnsResolver answer for $host (rcode=$rcode)"))
                        }
                    }

                    override fun onError(error: DnsResolver.DnsException) {
                        if (!cont.isActive) return
                        cont.resumeWithException(IOException("DnsResolver error for $host: ${error.message}", error))
                    }
                }
            )
        }
    }

    companion object {
        private const val CACHE_TTL_MS = 60_000L
        private const val MAX_CACHE_ENTRIES = 512
        private val dnsExecutor = Executors.newFixedThreadPool(4)

        fun parseIpLiteralOrNull(host: String): InetAddress? {
            val trimmed = host.trim().removePrefix("[").removeSuffix("]")
            if (trimmed.isEmpty()) return null
            // Check IPv4 numeric literal
            val ipv4Parts = trimmed.split('.')
            if (ipv4Parts.size == 4 && ipv4Parts.all { part ->
                    part.isNotEmpty() && part.all { it.isDigit() } && (part.toIntOrNull() in 0..255)
                }
            ) {
                val bytes = ByteArray(4) { i -> ipv4Parts[i].toInt().toByte() }
                return InetAddress.getByAddress(bytes)
            }
            // Check IPv6 literal (contains ':')
            if (trimmed.contains(':') && trimmed.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) {
                return runCatching { InetAddress.getByName(trimmed) }.getOrNull()
            }
            return null
        }
    }
}

/**
 * Pure Kotlin RFC 1035 UDP DNS resolver strictly bound through OutboundSocketBinder.
 * Works on both Android and JVM unit tests with zero external dependencies.
 */
class RawUdpDnsClient(
    private val binder: OutboundSocketBinder,
    private val servers: List<InetAddress> = listOf(
        InetAddress.getByName("8.8.8.8"),
        InetAddress.getByName("1.1.1.1")
    ),
    private val port: Int = 53,
    private val timeoutMs: Int = 3500
) : HostResolver {

    private val txId = AtomicInteger(1)

    override suspend fun resolve(host: String): List<InetAddress> = withContext(Dispatchers.IO) {
        AndroidVpnDnsResolver.parseIpLiteralOrNull(host)?.let { return@withContext listOf(it) }

        var lastError: Exception? = null
        for (server in servers) {
            try {
                val v4 = queryRecord(server, host, TYPE_A)
                if (v4.isNotEmpty()) return@withContext v4
                val v6 = queryRecord(server, host, TYPE_AAAA)
                if (v6.isNotEmpty()) return@withContext v6
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw IOException("UDP DNS lookup failed for $host: ${lastError?.message}", lastError)
    }

    private fun queryRecord(server: InetAddress, host: String, qType: Int): List<InetAddress> {
        val id = (txId.getAndIncrement() and 0xFFFF).let { if (it == 0) 1 else it }
        val queryBytes = buildDnsQuery(id, host, qType)
        val socket = DatagramSocket(null)
        try {
            binder.bindUdpSocket(socket, server is Inet6Address)
            if (!socket.isBound) {
                socket.bind(null)
            }
            socket.soTimeout = timeoutMs
            socket.send(DatagramPacket(queryBytes, queryBytes.size, server, port))

            val respBuf = ByteArray(1500)
            val respPacket = DatagramPacket(respBuf, respBuf.size)
            socket.receive(respPacket)
            return parseDnsResponse(respBuf, respPacket.length, id)
        } finally {
            runCatching { socket.close() }
        }
    }

    companion object {
        const val TYPE_A = 1
        const val TYPE_AAAA = 28

        fun buildDnsQuery(id: Int, host: String, qType: Int): ByteArray {
            val out = ByteArrayOutputStream(64)
            // Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
            out.write((id ushr 8) and 0xFF)
            out.write(id and 0xFF)
            out.write(0x01)
            out.write(0x00)
            out.write(0x00); out.write(0x01)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)

            val labels = host.trimEnd('.').split('.')
            for (label in labels) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                if (bytes.isEmpty() || bytes.size > 63) {
                    throw IOException("Invalid DNS label in host: $host")
                }
                out.write(bytes.size)
                out.write(bytes)
            }
            out.write(0x00) // root terminator
            out.write((qType ushr 8) and 0xFF)
            out.write(qType and 0xFF)
            out.write(0x00); out.write(0x01) // QCLASS = IN
            return out.toByteArray()
        }

        fun parseDnsResponse(buf: ByteArray, len: Int, expectedId: Int): List<InetAddress> {
            if (len < 12) throw IOException("DNS response too short: $len")
            val respId = ((buf[0].toInt() and 0xFF) shl 8) or (buf[1].toInt() and 0xFF)
            if (respId != expectedId) throw IOException("DNS txId mismatch: expected=$expectedId actual=$respId")

            val rcode = buf[3].toInt() and 0x0F
            if (rcode != 0) return emptyList()

            val qdCount = ((buf[4].toInt() and 0xFF) shl 8) or (buf[5].toInt() and 0xFF)
            val anCount = ((buf[6].toInt() and 0xFF) shl 8) or (buf[7].toInt() and 0xFF)

            var offset = 12
            repeat(qdCount) {
                offset = skipDnsName(buf, len, offset)
                offset += 4 // QTYPE + QCLASS
                if (offset > len) throw IOException("Truncated DNS question")
            }

            val results = mutableListOf<InetAddress>()
            repeat(anCount) {
                if (offset >= len) return results
                offset = skipDnsName(buf, len, offset)
                if (offset + 10 > len) return results
                val type = ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
                val rdLen = ((buf[offset + 8].toInt() and 0xFF) shl 8) or (buf[offset + 9].toInt() and 0xFF)
                offset += 10
                if (offset + rdLen > len) return results

                if (type == TYPE_A && rdLen == 4) {
                    val ip = buf.copyOfRange(offset, offset + 4)
                    results.add(InetAddress.getByAddress(ip))
                } else if (type == TYPE_AAAA && rdLen == 16) {
                    val ip = buf.copyOfRange(offset, offset + 16)
                    results.add(InetAddress.getByAddress(ip))
                }
                offset += rdLen
            }
            return results
        }

        private fun skipDnsName(buf: ByteArray, len: Int, start: Int): Int {
            var idx = start
            while (idx < len) {
                val b = buf[idx].toInt() and 0xFF
                if (b == 0) return idx + 1
                if ((b and 0xC0) == 0xC0) {
                    return idx + 2
                }
                idx += 1 + b
            }
            throw IOException("Truncated DNS name")
        }
    }
}
