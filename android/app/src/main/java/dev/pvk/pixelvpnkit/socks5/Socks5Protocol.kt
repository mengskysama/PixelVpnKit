package dev.pvk.pixelvpnkit.socks5

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.security.MessageDigest
import java.util.concurrent.ConcurrentLinkedQueue

object Socks5Constants {
    const val VERSION: Byte = 0x05
    const val METHOD_NO_AUTH: Byte = 0x00
    const val METHOD_USER_PASS: Byte = 0x02
    const val METHOD_NO_ACCEPTABLE: Byte = 0xFF.toByte()

    const val AUTH_VERSION: Byte = 0x01
    const val AUTH_SUCCESS: Byte = 0x00
    const val AUTH_FAILURE: Byte = 0x01

    const val CMD_CONNECT: Byte = 0x01
    const val CMD_BIND: Byte = 0x02
    const val CMD_UDP_ASSOCIATE: Byte = 0x03

    const val ATYP_IPV4: Byte = 0x01
    const val ATYP_DOMAIN: Byte = 0x03
    const val ATYP_IPV6: Byte = 0x04

    const val REP_SUCCEEDED: Byte = 0x00
    const val REP_GENERAL_FAILURE: Byte = 0x01
    const val REP_NOT_ALLOWED: Byte = 0x02
    const val REP_NETWORK_UNREACHABLE: Byte = 0x03
    const val REP_HOST_UNREACHABLE: Byte = 0x04
    const val REP_CONNECTION_REFUSED: Byte = 0x05
    const val REP_COMMAND_NOT_SUPPORTED: Byte = 0x07
    const val REP_ADDR_TYPE_NOT_SUPPORTED: Byte = 0x08
}

sealed class SocksAddress {
    data class Ipv4(val address: Inet4Address) : SocksAddress()
    data class Ipv6(val address: Inet6Address) : SocksAddress()
    data class Domain(val host: String) : SocksAddress()

    fun displayHost(): String = when (this) {
        is Ipv4 -> address.hostAddress ?: ""
        is Ipv6 -> address.hostAddress ?: ""
        is Domain -> host
    }
}

data class ParsedUdpPacket(
    val destAddress: SocksAddress,
    val destPort: Int,
    val payloadOffset: Int,
    val payloadLength: Int
)

object Socks5Codec {

    fun readExact(input: InputStream, buf: ByteArray, offset: Int = 0, len: Int = buf.size) {
        var read = 0
        while (read < len) {
            val n = input.read(buf, offset + read, len - read)
            if (n < 0) throw EOFException("Unexpected EOF while reading $len bytes (got $read)")
            read += n
        }
    }

    fun readByte(input: InputStream): Int {
        val b = input.read()
        if (b < 0) throw EOFException("Unexpected EOF")
        return b
    }

    fun readAddress(input: InputStream, atyp: Int): SocksAddress {
        return when (atyp.toByte()) {
            Socks5Constants.ATYP_IPV4 -> {
                val raw = ByteArray(4)
                readExact(input, raw)
                SocksAddress.Ipv4(InetAddress.getByAddress(raw) as Inet4Address)
            }
            Socks5Constants.ATYP_IPV6 -> {
                val raw = ByteArray(16)
                readExact(input, raw)
                SocksAddress.Ipv6(InetAddress.getByAddress(raw) as Inet6Address)
            }
            Socks5Constants.ATYP_DOMAIN -> {
                val len = readByte(input)
                if (len <= 0) throw IOException("Empty domain length in SOCKS5 address")
                val raw = ByteArray(len)
                readExact(input, raw)
                SocksAddress.Domain(String(raw, Charsets.US_ASCII))
            }
            else -> throw UnsupportedAddressTypeException(atyp)
        }
    }

    fun readPort(input: InputStream): Int {
        val hi = readByte(input)
        val lo = readByte(input)
        return (hi shl 8) or lo
    }

    fun buildReply(rep: Byte, bindAddr: InetAddress?, bindPort: Int): ByteArray {
        val out = ByteArrayOutputStream(22)
        out.write(Socks5Constants.VERSION.toInt())
        out.write(rep.toInt())
        out.write(0x00) // RSV
        when (bindAddr) {
            is Inet6Address -> {
                out.write(Socks5Constants.ATYP_IPV6.toInt())
                out.write(bindAddr.address)
            }
            is Inet4Address -> {
                out.write(Socks5Constants.ATYP_IPV4.toInt())
                out.write(bindAddr.address)
            }
            else -> {
                out.write(Socks5Constants.ATYP_IPV4.toInt())
                out.write(byteArrayOf(0, 0, 0, 0))
            }
        }
        out.write((bindPort ushr 8) and 0xFF)
        out.write(bindPort and 0xFF)
        return out.toByteArray()
    }

    /**
     * Parses RFC 1928 Section 7 SOCKS5 UDP Request Header.
     * Returns null if packet is malformed or fragmented (FRAG != 0).
     */
    fun parseUdpDatagram(buf: ByteArray, length: Int): ParsedUdpPacket? {
        if (length < 10) return null
        // RSV must be 0x0000, FRAG != 0 is dropped per RFC 1928
        if (buf[0].toInt() != 0 || buf[1].toInt() != 0 || buf[2].toInt() != 0) return null

        val atyp = buf[3]
        var offset = 4
        val addr: SocksAddress = when (atyp) {
            Socks5Constants.ATYP_IPV4 -> {
                if (offset + 4 + 2 > length) return null
                val raw = buf.copyOfRange(offset, offset + 4)
                offset += 4
                SocksAddress.Ipv4(InetAddress.getByAddress(raw) as Inet4Address)
            }
            Socks5Constants.ATYP_IPV6 -> {
                if (offset + 16 + 2 > length) return null
                val raw = buf.copyOfRange(offset, offset + 16)
                offset += 16
                SocksAddress.Ipv6(InetAddress.getByAddress(raw) as Inet6Address)
            }
            Socks5Constants.ATYP_DOMAIN -> {
                if (offset + 1 > length) return null
                val dLen = buf[offset].toInt() and 0xFF
                offset += 1
                if (dLen <= 0 || offset + dLen + 2 > length) return null
                val host = String(buf, offset, dLen, Charsets.US_ASCII)
                offset += dLen
                SocksAddress.Domain(host)
            }
            else -> return null
        }

        val port = ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)
        offset += 2
        if (port <= 0) return null
        return ParsedUdpPacket(
            destAddress = addr,
            destPort = port,
            payloadOffset = offset,
            payloadLength = length - offset
        )
    }

    fun buildUdpDatagram(
        srcAddr: InetAddress,
        srcPort: Int,
        payload: ByteArray,
        payloadOffset: Int,
        payloadLength: Int
    ): ByteArray {
        val addrBytes = srcAddr.address
        val atyp = if (srcAddr is Inet6Address) Socks5Constants.ATYP_IPV6 else Socks5Constants.ATYP_IPV4
        val headerLen = 4 + addrBytes.size + 2
        val result = ByteArray(headerLen + payloadLength)
        result[0] = 0x00
        result[1] = 0x00
        result[2] = 0x00 // FRAG = 0
        result[3] = atyp
        System.arraycopy(addrBytes, 0, result, 4, addrBytes.size)
        val portPos = 4 + addrBytes.size
        result[portPos] = ((srcPort ushr 8) and 0xFF).toByte()
        result[portPos + 1] = (srcPort and 0xFF).toByte()
        System.arraycopy(payload, payloadOffset, result, headerLen, payloadLength)
        return result
    }

    fun constantTimeEquals(expected: String, actual: String): Boolean {
        val a = expected.toByteArray(Charsets.UTF_8)
        val b = actual.toByteArray(Charsets.UTF_8)
        return MessageDigest.isEqual(a, b)
    }
}

class UnsupportedAddressTypeException(val atyp: Int) : IOException("Unsupported SOCKS5 ATYP: $atyp")

/**
 * Simple lock-free pool of fixed-size byte buffers to keep GC churn minimal during heavy TCP streaming.
 */
object ByteBufferPool {
    const val BUFFER_SIZE = 32 * 1024
    private const val MAX_POOLED = 64
    private val queue = ConcurrentLinkedQueue<ByteArray>()

    fun borrow(): ByteArray = queue.poll() ?: ByteArray(BUFFER_SIZE)

    fun release(buf: ByteArray) {
        if (buf.size == BUFFER_SIZE && queue.size < MAX_POOLED) {
            queue.offer(buf)
        }
    }
}
