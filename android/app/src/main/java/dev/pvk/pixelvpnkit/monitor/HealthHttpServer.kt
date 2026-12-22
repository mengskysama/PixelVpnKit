package dev.pvk.pixelvpnkit.monitor

import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.RuntimeSnapshot
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

/**
 * Minimal zero-dependency LAN HTTP /health JSON endpoint for OpenWrt / browser monitoring.
 */
class HealthHttpServer(
    private val listenHost: String,
    private val port: Int,
    private val snapshotProvider: () -> RuntimeSnapshot,
    private val scope: CoroutineScope
) {
    @Volatile
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null

    fun start() {
        if (serverSocket?.isClosed == false) return
        try {
            val ss = ServerSocket()
            ss.reuseAddress = true
            ss.bind(InetSocketAddress(InetAddress.getByName(listenHost), port), 32)
            serverSocket = ss
            AppLog.i("HealthHTTP", "Listening on http://$listenHost:${ss.localPort}/health")
            acceptJob = scope.launch(Dispatchers.IO) {
                while (isActive && !ss.isClosed) {
                    val sock = try {
                        ss.accept()
                    } catch (_: Exception) {
                        break
                    }
                    if (!isLocalPeer(sock.inetAddress)) {
                        runCatching { sock.close() }
                        continue
                    }
                    launch(Dispatchers.IO) { handleRequest(sock) }
                }
            }
        } catch (e: Exception) {
            AppLog.w("HealthHTTP", "Failed to bind health endpoint on :$port (${e.message})")
        }
    }

    fun stop() {
        acceptJob?.cancel()
        acceptJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    internal fun isLocalPeer(peer: InetAddress): Boolean =
        peer.isLoopbackAddress || peer.isSiteLocalAddress || peer.isLinkLocalAddress ||
            (peer.address.size == 16 && (peer.address[0].toInt() and 0xfe) == 0xfc)

    private fun handleRequest(socket: Socket) {
        try {
            socket.soTimeout = 3000
            val reader = BufferedReader(InputStreamReader(socket.inputStream, Charsets.US_ASCII))
            val reqLine = reader.readLine() ?: return
            val path = reqLine.split(' ').getOrNull(1) ?: "/"
            if (path != "/health" && path != "/") {
                val resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                socket.outputStream.write(resp.toByteArray(Charsets.US_ASCII))
                socket.outputStream.flush()
                return
            }

            val s = snapshotProvider()
            val status = if (s.isReady) "200 OK" else "503 Service Unavailable"
            val json = buildJson(s)
            val bodyBytes = json.toByteArray(Charsets.UTF_8)
            val headers = "HTTP/1.1 $status\r\n" +
                "Content-Type: application/json; charset=utf-8\r\n" +
                "Content-Length: ${bodyBytes.size}\r\n" +
                "Connection: close\r\n\r\n"
            socket.outputStream.write(headers.toByteArray(Charsets.US_ASCII))
            socket.outputStream.write(bodyBytes)
            socket.outputStream.flush()
        } catch (_: Exception) {
            // Ignore transient client errors
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun buildJson(s: RuntimeSnapshot): String {
        val ipsJson = s.vpnLocalIps.joinToString(",") { "\"${esc(it)}\"" }
        return """{
  "service_running": ${s.serviceRunning},
  "keepalive_enabled": ${s.keepaliveEnabled},
  "app_layer_probe_enabled": ${s.appLayerProbeEnabled},
  "strict_vpn_binding": ${s.strictVpnBinding},
  "handshake_proxy_enabled": true,
  "handshake_auto_config_proxy": ${s.handshakeGlobalProxyApplied},
  "handshake_proxy_active": ${s.handshakeProxyActive},
  "global_proxy_status": "${s.proxyStatus}",
  "global_proxy_cleanup_pending": ${s.proxyCleanupPending},
  "handshake_global_proxy_applied": ${s.handshakeGlobalProxyApplied},
  "handshake_active_routed": ${s.handshakeProxyActiveRouted},
  "handshake_active_direct": ${s.handshakeProxyActiveDirect},
  "handshake_routed_count": ${s.handshakeProxyRoutedCount},
  "handshake_direct_count": ${s.handshakeProxyDirectCount},
  "engine_state": "${s.engineState.name}",
  "vpn_present": ${s.vpnPresent},
  "vpn_validated": ${s.vpnValidated},
  "vpn_interface": "${esc(s.vpnInterface)}",
  "vpn_local_ips": [$ipsJson],
  "active_bind_mode": "${esc(s.activeBindMode)}",
  "socks_listening": ${s.socksListening},
  "socks_serving": ${s.isReady},
  "lan_ip": "${esc(s.lanIp)}",
  "socks_port": ${s.socksPort},
  "active_tcp": ${s.activeTcpSessions},
  "active_udp": ${s.activeUdpSessions},
  "total_handled": ${s.totalConnectionsHandled},
  "total_rejected_by_gate": ${s.totalRejectedByGate},
  "last_keepalive_latency_ms": ${s.lastKeepaliveLatencyMs},
  "last_tcp_connect_latency_ms": ${s.lastTcpConnectLatencyMs},
  "exit_ip": "${esc(s.exitIp)}",
  "exit_loc": "${esc(s.exitLoc)}",
  "exit_colo": "${esc(s.exitColo)}",
  "wifi_adb_status": "${esc(s.wifiAdbStatus)}",
  "recovery_count": ${s.recoveryCount},
  "battery_pct": ${s.battery.levelPct},
  "battery_temp_c": ${s.battery.temperatureC},
  "charging": ${s.battery.isCharging},
  "uptime_sec": ${s.uptimeSeconds()},
  "last_error": "${esc(s.lastError)}"
}"""
    }

    private fun esc(v: String): String =
        v.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ")
}
