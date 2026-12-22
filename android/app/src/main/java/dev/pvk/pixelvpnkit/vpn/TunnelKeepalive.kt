package dev.pvk.pixelvpnkit.vpn

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.IOException
import java.io.InputStreamReader
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class ExitTraceResult(
    val ok: Boolean,
    val ip: String = "",
    val loc: String = "",
    val colo: String = "",
    val latencyMs: Long = -1,
    val error: String = "",
    val tcpConnectLatencyMs: Long = -1
)

interface TunnelProbe {
    suspend fun probeExitTrace(binder: OutboundSocketBinder, resolver: HostResolver): ExitTraceResult
}

/**
 * Performs lightweight HTTPS exit-trace probes strictly over VpnBinder-bound sockets:
 * 1.1.1.1/cdn-cgi/trace -> verifies tunnel liveness, actual external exit IP & country code (loc != CN).
 */
class DefaultTunnelProbe(
    private val connectTimeoutMs: Int = 10_000,
    private val readTimeoutMs: Int = 10_000,
    private val probePort: Int = 443
) : TunnelProbe {

    private val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory

    override suspend fun probeExitTrace(
        binder: OutboundSocketBinder,
        resolver: HostResolver
    ): ExitTraceResult = withContext(Dispatchers.IO) {
        val host = "1.1.1.1"
        val start = System.nanoTime()
        var tcpLatency = -1L
        try {
            val targetIp = resolver.resolve(host).firstOrNull() ?: throw IOException("Failed to resolve $host")
            val endpoint = InetSocketAddress(targetIp, probePort)
            val (statusLine, body) = Socket().use { socket ->
                binder.bindTcpSocket(socket, targetIp)
                socket.soTimeout = readTimeoutMs
                val connectStart = System.nanoTime()
                socket.connect(endpoint, connectTimeoutMs)
                tcpLatency = elapsedMs(connectStart)
                httpsGet(socket, host, probePort, "/cdn-cgi/trace")
            }
            val latency = elapsedMs(start)
            if (!statusLine.startsWith("HTTP/") || statusLine.split(' ').getOrNull(1) != "200") {
                return@withContext ExitTraceResult(
                    ok = false, latencyMs = latency, error = "HTTP $statusLine", tcpConnectLatencyMs = tcpLatency
                )
            }
            val map = body.lineSequence()
                .mapNotNull { line ->
                    val idx = line.indexOf('=')
                    if (idx > 0) line.substring(0, idx).trim() to line.substring(idx + 1).trim() else null
                }
                .toMap()
            val ip = map["ip"].orEmpty()
            val loc = map["loc"].orEmpty()
            val colo = map["colo"].orEmpty()
            val validNonCn = ip.isNotEmpty() && loc.isNotEmpty() && !loc.equals("CN", ignoreCase = true)
            ExitTraceResult(
                ok = validNonCn,
                ip = ip,
                loc = loc,
                colo = colo,
                latencyMs = latency,
                error = if (validNonCn) "" else "Invalid or CN exit detected (ip=$ip, loc=$loc)",
                tcpConnectLatencyMs = tcpLatency
            )
        } catch (e: Exception) {
            ExitTraceResult(
                ok = false,
                latencyMs = elapsedMs(start),
                error = "${e.javaClass.simpleName}: ${e.message}",
                tcpConnectLatencyMs = tcpLatency
            )
        }
    }

    private fun elapsedMs(start: Long): Long = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)

    private fun httpsGet(rawSocket: Socket, host: String, port: Int, path: String): Pair<String, String> {
        val sslSocket = sslFactory.createSocket(rawSocket, host, port, true) as SSLSocket
        try {
            sslSocket.soTimeout = readTimeoutMs
            sslSocket.sslParameters = sslSocket.sslParameters.apply {
                endpointIdentificationAlgorithm = "HTTPS"
            }
            sslSocket.startHandshake()

            val req = "GET $path HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "User-Agent: PixelVpnKit/0.1\r\n" +
                "Connection: close\r\n\r\n"
            sslSocket.outputStream.write(req.toByteArray(Charsets.US_ASCII))
            sslSocket.outputStream.flush()

            val reader = BufferedReader(InputStreamReader(sslSocket.inputStream, Charsets.UTF_8))
            val statusLine = reader.readLine() ?: throw IOException("Empty HTTP response from $host")

            // Drain response headers
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
            }

            val body = StringBuilder()
            while (body.length < 4096) {
                val line = reader.readLine() ?: break
                body.append(line).append('\n')
            }
            return statusLine to body.toString()
        } finally {
            runCatching { sslSocket.close() }
        }
    }
}
