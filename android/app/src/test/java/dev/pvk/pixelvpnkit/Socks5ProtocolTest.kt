package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.control.WildlifeConstants
import dev.pvk.pixelvpnkit.socks5.Socks5Codec
import dev.pvk.pixelvpnkit.socks5.SocksAddress
import dev.pvk.pixelvpnkit.vpn.AndroidVpnDnsResolver
import dev.pvk.pixelvpnkit.vpn.RawUdpDnsClient
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.net.InetAddress

class Socks5ProtocolTest {

    @Test
    fun udpDatagramRoundTripIpv4() {
        val payload = "hello-udp-vpn".toByteArray()
        val src = InetAddress.getByName("8.8.8.8")
        val packet = Socks5Codec.buildUdpDatagram(src, 53, payload, 0, payload.size)

        val parsed = Socks5Codec.parseUdpDatagram(packet, packet.size)
        assertNotNull(parsed)
        parsed!!
        assertTrue(parsed.destAddress is SocksAddress.Ipv4)
        assertEquals("8.8.8.8", parsed.destAddress.displayHost())
        assertEquals(53, parsed.destPort)
        assertArrayEquals(
            payload,
            packet.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength)
        )
    }

    @Test
    fun udpDatagramDropsFragmentedPackets() {
        val payload = "frag".toByteArray()
        val packet = Socks5Codec.buildUdpDatagram(InetAddress.getByName("1.1.1.1"), 443, payload, 0, payload.size)
        packet[2] = 0x01 // FRAG = 1 -> must be dropped per RFC 1928
        assertNull(Socks5Codec.parseUdpDatagram(packet, packet.size))
    }

    @Test
    fun udpDatagramParsesDomainHeader() {
        val host = "example.com".toByteArray(Charsets.US_ASCII)
        val payload = "ping".toByteArray()
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x00, 0x00, 0x00, 0x03, host.size.toByte()))
        out.write(host)
        out.write(byteArrayOf(0x01, 0xBB.toByte())) // port 443
        out.write(payload)
        val raw = out.toByteArray()

        val parsed = Socks5Codec.parseUdpDatagram(raw, raw.size)
        assertNotNull(parsed)
        parsed!!
        assertEquals(SocksAddress.Domain("example.com"), parsed.destAddress)
        assertEquals(443, parsed.destPort)
        assertArrayEquals(payload, raw.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + parsed.payloadLength))
    }

    @Test
    fun rawUdpDnsBuildsAndParsesCompressedResponse() {
        val txId = 0x1234
        val query = RawUdpDnsClient.buildDnsQuery(txId, "www.gstatic.com", RawUdpDnsClient.TYPE_A)
        assertTrue(query.size > 12)

        // Construct a minimal DNS A response pointing to 142.250.190.67 with compression pointer 0xC00C
        val resp = ByteArrayOutputStream()
        resp.write(query, 0, query.size)
        val bytes = resp.toByteArray()
        bytes[2] = 0x81.toByte() // QR=1, RD=1
        bytes[3] = 0x80.toByte() // RA=1, RCODE=0
        bytes[7] = 0x01 // ANCOUNT = 1

        val full = ByteArrayOutputStream()
        full.write(bytes)
        // Name pointer to offset 12 (0xC0 0x0C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, IP=142.250.190.67
        full.write(
            byteArrayOf(
                0xC0.toByte(), 0x0C,
                0x00, 0x01,
                0x00, 0x01,
                0x00, 0x00, 0x00, 0x3C,
                0x00, 0x04,
                142.toByte(), 250.toByte(), 190.toByte(), 67.toByte()
            )
        )
        val fullBytes = full.toByteArray()
        val parsed = RawUdpDnsClient.parseDnsResponse(fullBytes, fullBytes.size, txId)
        assertEquals(1, parsed.size)
        assertEquals("142.250.190.67", parsed[0].hostAddress)
    }

    @Test
    fun ipLiteralParserHandlesIpv4AndIpv6() {
        assertEquals("1.1.1.1", AndroidVpnDnsResolver.parseIpLiteralOrNull("1.1.1.1")?.hostAddress)
        assertNotNull(AndroidVpnDnsResolver.parseIpLiteralOrNull("2606:4700:4700::1111"))
        assertNull(AndroidVpnDnsResolver.parseIpLiteralOrNull("openai.com"))
    }

    @Test
    fun parsesWildlifeTileComponentFromDumpsys() {
        val sample = """
            Service Resolver Table:
              com.google.android.apps.privacy.wildlife/.quicksettings.WildlifeVpnTileService filter e1903d2
                Action: "android.service.quicksettings.action.QS_TILE"
        """.trimIndent()
        assertEquals(
            "com.google.android.apps.privacy.wildlife/.quicksettings.WildlifeVpnTileService",
            WildlifeConstants.parseTileComponentFromDumpsys(sample)
        )
    }

    @Test
    fun parsesWildlifeOwnerFromVpnManagement() {
        val activeWildlife = """
            VPNs:
              0: com.google.android.apps.privacy.wildlife
                Active package name: com.google.android.apps.privacy.wildlife
                Active vpn type: 2
        """.trimIndent()
        assertTrue(WildlifeConstants.parseWildlifeOwnerFromVpnManagement(activeWildlife))

        val disconnectedWildlife = """
            VPNs:
              0: com.google.android.apps.privacy.wildlife
                Active package name: com.google.android.apps.privacy.wildlife
                Active vpn type: -1
        """.trimIndent()
        assertFalse(WildlifeConstants.parseWildlifeOwnerFromVpnManagement(disconnectedWildlife))

        val otherVpn = """
            VPNs:
              0: com.other.vpn
                Active package name: com.other.vpn
                Active vpn type: 1
        """.trimIndent()
        assertFalse(WildlifeConstants.parseWildlifeOwnerFromVpnManagement(otherVpn))
    }
}
