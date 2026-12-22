package dev.pvk.pixelvpnkit.proxy

import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.Socket

/** The transport may be a physical TCP socket or a WebSocket stream. */
internal object Socks5UpstreamClient {
    fun connect(
        sock: Socket,
        targetHost: String,
        targetPort: Int,
        username: String = "",
        password: String = ""
    ): Socket {
        try {
            val input = sock.getInputStream()
            val output = sock.getOutputStream()

            val hasAuth = username.isNotEmpty() || password.isNotEmpty()
            if (hasAuth) {
                output.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
            } else {
                output.write(byteArrayOf(0x05, 0x01, 0x00))
            }
            output.flush()

            val methodReply = readExact(input, 2)
            if (methodReply[0] != 0x05.toByte()) {
                throw IOException("Invalid SOCKS5 version: ${methodReply[0]}")
            }
            when (methodReply[1].toInt() and 0xFF) {
                0x00 -> Unit
                0x02 -> {
                    if (!hasAuth) throw IOException("Unexpected authentication request")
                    val uBytes = username.toByteArray(Charsets.UTF_8)
                    val pBytes = password.toByteArray(Charsets.UTF_8)
                    if (uBytes.size > 255 || pBytes.size > 255) {
                        throw IOException("SOCKS5 credentials exceed 255 bytes")
                    }
                    val authPkt = ByteArray(3 + uBytes.size + pBytes.size)
                    authPkt[0] = 0x01
                    authPkt[1] = uBytes.size.toByte()
                    System.arraycopy(uBytes, 0, authPkt, 2, uBytes.size)
                    authPkt[2 + uBytes.size] = pBytes.size.toByte()
                    System.arraycopy(pBytes, 0, authPkt, 3 + uBytes.size, pBytes.size)
                    output.write(authPkt)
                    output.flush()

                    val authReply = readExact(input, 2)
                    if (authReply[1] != 0x00.toByte()) {
                        throw IOException("SOCKS5 authentication rejected (status=${authReply[1]})")
                    }
                }
                else -> throw IOException("SOCKS5 server rejected auth methods (method=${methodReply[1].toInt() and 0xFF})")
            }

            // Always send ATYP=0x03 (DOMAINNAME) so remote proxy resolves DNS cleanly.
            val hostBytes = targetHost.toByteArray(Charsets.US_ASCII)
            if (hostBytes.size > 255) throw IOException("Target host too long")
            val req = ByteArray(4 + 1 + hostBytes.size + 2)
            req[0] = 0x05
            req[1] = 0x01 // CONNECT
            req[2] = 0x00
            req[3] = 0x03 // DOMAINNAME
            req[4] = hostBytes.size.toByte()
            System.arraycopy(hostBytes, 0, req, 5, hostBytes.size)
            req[5 + hostBytes.size] = ((targetPort ushr 8) and 0xFF).toByte()
            req[6 + hostBytes.size] = (targetPort and 0xFF).toByte()
            output.write(req)
            output.flush()

            val repHead = readExact(input, 4)
            if (repHead[0] != 0x05.toByte()) {
                throw IOException("Invalid SOCKS5 reply version: ${repHead[0]}")
            }
            val rep = repHead[1].toInt() and 0xFF
            if (rep != 0x00) {
                throw IOException("SOCKS5 CONNECT failed with REP=0x${rep.toString(16)}")
            }
            when (repHead[3].toInt() and 0xFF) {
                0x01 -> readExact(input, 4 + 2)
                0x04 -> readExact(input, 16 + 2)
                0x03 -> {
                    val len = readExact(input, 1)[0].toInt() and 0xFF
                    readExact(input, len + 2)
                }
                else -> throw IOException("Unknown SOCKS5 reply ATYP=${repHead[3]}")
            }
            return sock
        } catch (e: Exception) {
            runCatching { sock.close() }
            throw e
        }
    }

    private fun readExact(input: InputStream, len: Int): ByteArray {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = input.read(buf, off, len - off)
            if (n < 0) throw EOFException("Unexpected EOF from upstream")
            off += n
        }
        return buf
    }
}
