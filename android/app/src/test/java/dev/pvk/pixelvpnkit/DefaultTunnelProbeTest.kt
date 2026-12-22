package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.vpn.DefaultTunnelProbe
import dev.pvk.pixelvpnkit.vpn.HostResolver
import dev.pvk.pixelvpnkit.vpn.SystemDefaultBinder
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

class DefaultTunnelProbeTest {
    @Test
    fun tcpLatencyExcludesWaitingForTls() = runBlocking {
        val loopback = InetAddress.getByName("127.0.0.1")
        ServerSocket(0, 1, loopback).use { server ->
            server.soTimeout = 3000
            val peer = CompletableFuture.runAsync {
                server.accept().use { socket ->
                    socket.soTimeout = 3000
                    check(socket.getInputStream().read() >= 0)
                    Thread.sleep(150)
                }
            }
            val probe = DefaultTunnelProbe(connectTimeoutMs = 3000, readTimeoutMs = 3000, probePort = server.localPort)
            val result = probe.probeExitTrace(SystemDefaultBinder, object : HostResolver {
                override suspend fun resolve(host: String) = listOf(loopback)
            })
            peer.get(3, TimeUnit.SECONDS)

            assertFalse(result.ok)
            assertTrue(result.tcpConnectLatencyMs >= 0)
            assertTrue(result.latencyMs - result.tcpConnectLatencyMs >= 100)
        }
    }
}
