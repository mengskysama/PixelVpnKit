package dev.pvk.pixelvpnkit.proxy

import dev.pvk.pixelvpnkit.data.AppLog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class BuiltinRegion(
    val id: String,
    val name: String,
    val nameZh: String,
    val iface: String = "",
    val available: Boolean = true
) {
    fun displayLabel(isChinese: Boolean): String {
        val base = if (isChinese && nameZh.isNotBlank()) nameZh else name.ifBlank { id }
        return if (available) base else if (isChinese) "$base（离线）" else "$base (offline)"
    }
}

data class BuiltinRegionsResult(
    val ok: Boolean,
    val defaultRegion: String = "ca",
    val wsPath: String = "/ws",
    val regions: List<BuiltinRegion> = emptyList(),
    val error: String = "",
    val rawJson: String = ""
) {
    companion object {
        /**
         * Minimal single-item placeholder used ONLY before the first successful GET /api/v1/regions.
         * Region catalog is 100% server-driven and cached locally in SharedPreferences.
         */
        fun minimalFallbackRegion(selectedId: String = WssSocks5Client.DEFAULT_REGION_ID): List<BuiltinRegion> {
            val id = selectedId.trim().ifBlank { WssSocks5Client.DEFAULT_REGION_ID }
            return if (id.equals("ca", ignoreCase = true)) {
                listOf(BuiltinRegion("ca", "Canada", "加拿大", "", true))
            } else {
                listOf(BuiltinRegion(id, id, id, "", true))
            }
        }
    }
}

/**
 * Pure Kotlin RFC 6455 WebSocket-over-TLS client + SOCKS5 TCP-over-WS dialer for the built-in
 * upstream relay (wss://pixelvxnkit.mengsky.net).
 *
 * All connections bind explicitly to the physical non-VPN network via UnderlyingSocketBinder so
 * Google VPN Rekey never loops back through the active VPN tunnel.
 */
object WssSocks5Client {
    const val DEFAULT_BUILTIN_HOST = "pixelvxnkit.mengsky.net"
    const val DEFAULT_BUILTIN_PORT = 443
    const val DEFAULT_WS_PATH = "/ws"
    const val DEFAULT_REGIONS_PATH = "/api/v1/regions"
    const val DEFAULT_REGION_ID = "ca"

    private const val CONNECT_TIMEOUT_MS = 10_000
    private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    private val rng = SecureRandom()

    suspend fun fetchRegions(
        host: String = DEFAULT_BUILTIN_HOST,
        port: Int = DEFAULT_BUILTIN_PORT,
        underlyingBinder: UnderlyingSocketBinder,
        sslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
        useTls: Boolean = true
    ): BuiltinRegionsResult = withContext(Dispatchers.IO) {
        var sock: Socket? = null
        try {
            sock = openSocket(host, port, underlyingBinder, sslFactory, useTls)
            val req = "GET $DEFAULT_REGIONS_PATH HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "User-Agent: PixelVpnKit/0.1\r\n" +
                "Accept: application/json\r\n" +
                "Connection: close\r\n\r\n"
            sock.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
            sock.getOutputStream().flush()

            val inp = sock.getInputStream()
            val headerBytes = HandshakeSplitProxyServer.readHttpHeaderBlock(inp)
                ?: throw EOFException("Empty HTTP response from $host")
            val headerText = String(headerBytes, Charsets.ISO_8859_1)
            val lines = headerText.split("\r\n")
            val statusLine = lines.firstOrNull().orEmpty()
            val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: -1
            if (code !in 200..299) {
                throw IOException("HTTP $statusLine")
            }

            val isChunked = lines.any {
                it.startsWith("Transfer-Encoding:", ignoreCase = true) && it.contains("chunked", ignoreCase = true)
            }
            val rawBody = inp.readBytes()
            val bodyBytes = if (isChunked) decodeChunked(rawBody) else rawBody
            val json = String(bodyBytes, Charsets.UTF_8)
            parseRegionsJson(json)
        } catch (e: Exception) {
            AppLog.w("BuiltinWss", "fetchRegions failed: ${e.message}")
            BuiltinRegionsResult(
                ok = false,
                error = "${e.javaClass.simpleName}: ${e.message}"
            )
        } finally {
            runCatching { sock?.close() }
        }
    }

    fun dialSocks5OverWss(
        host: String = DEFAULT_BUILTIN_HOST,
        port: Int = DEFAULT_BUILTIN_PORT,
        regionId: String = DEFAULT_REGION_ID,
        path: String = DEFAULT_WS_PATH,
        targetHost: String,
        targetPort: Int,
        underlyingBinder: UnderlyingSocketBinder,
        sslFactory: SSLSocketFactory = SSLSocketFactory.getDefault() as SSLSocketFactory,
        useTls: Boolean = true
    ): Socket {
        val cleanRegion = regionId.trim().lowercase().ifEmpty { DEFAULT_REGION_ID }
        require(cleanRegion.matches(Regex("[a-z0-9_-]+"))) { "Invalid region ID" }
        val wsPath = "${validPath(path)}?region=$cleanRegion"
        val raw = openSocket(host, port, underlyingBinder, sslFactory, useTls)
        val wsSocket = try {
            performWebSocketHandshake(raw, host, port, wsPath)
            WssTunnelSocket(raw)
        } catch (e: Exception) {
            runCatching { raw.close() }
            throw e
        }

        return Socks5UpstreamClient.connect(wsSocket, targetHost, targetPort)
    }

    private fun validPath(path: String) =
        path.takeIf { it.matches(Regex("/[a-zA-Z0-9_./-]+")) && !it.startsWith("//") } ?: DEFAULT_WS_PATH

    private fun openSocket(
        host: String,
        port: Int,
        underlyingBinder: UnderlyingSocketBinder,
        sslFactory: SSLSocketFactory,
        useTls: Boolean
    ): Socket {
        val addr = if (HandshakeSplitProxyServer.isIpLiteral(host)) {
            InetAddress.getByName(host)
        } else {
            underlyingBinder.resolve(host).firstOrNull()
                ?: throw IOException("Unable to resolve $host")
        }
        val raw = Socket(Proxy.NO_PROXY)
        try {
            raw.tcpNoDelay = true
            raw.soTimeout = CONNECT_TIMEOUT_MS
            underlyingBinder.bind(raw)
            raw.connect(InetSocketAddress(addr, port), CONNECT_TIMEOUT_MS)
            if (!useTls) return raw

            val ssl = sslFactory.createSocket(raw, host, port, true) as SSLSocket
            ssl.soTimeout = CONNECT_TIMEOUT_MS
            if (!HandshakeSplitProxyServer.isIpLiteral(host)) {
                val params = ssl.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                params.serverNames = listOf(SNIHostName(host))
                ssl.sslParameters = params
            }
            ssl.startHandshake()
            return ssl
        } catch (e: Exception) {
            runCatching { raw.close() }
            throw e
        }
    }

    private fun performWebSocketHandshake(sock: Socket, host: String, port: Int, path: String) {
        val nonce = ByteArray(16)
        rng.nextBytes(nonce)
        val wsKey = Base64.getEncoder().encodeToString(nonce)
        val hostHeader = if (port == 443 || port == 80) host else "$host:$port"
        val req = "GET $path HTTP/1.1\r\n" +
            "Host: $hostHeader\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            "Sec-WebSocket-Key: $wsKey\r\n" +
            "Sec-WebSocket-Version: 13\r\n" +
            "User-Agent: PixelVpnKit/0.1\r\n\r\n"
        sock.getOutputStream().write(req.toByteArray(Charsets.US_ASCII))
        sock.getOutputStream().flush()

        val respBytes = HandshakeSplitProxyServer.readHttpHeaderBlock(sock.getInputStream())
            ?: throw EOFException("Server closed during WebSocket handshake")
        val respText = String(respBytes, Charsets.ISO_8859_1)
        val lines = respText.split("\r\n")
        val statusLine = lines.firstOrNull().orEmpty()
        val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: -1
        if (code != 101) {
            throw IOException("WebSocket upgrade failed: $statusLine")
        }

        val expectedAccept = Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-1").digest((wsKey + WS_GUID).toByteArray(Charsets.US_ASCII))
        )
        val acceptHeader = lines.drop(1)
            .firstOrNull { it.startsWith("Sec-WebSocket-Accept:", ignoreCase = true) }
            ?.substringAfter(':')
            ?.trim()
        if (acceptHeader != expectedAccept) {
            throw IOException("Invalid Sec-WebSocket-Accept header")
        }
    }

    internal fun decodeChunked(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < data.size) {
            var lineEnd = pos
            while (lineEnd + 1 < data.size && !(data[lineEnd] == '\r'.code.toByte() && data[lineEnd + 1] == '\n'.code.toByte())) {
                lineEnd++
            }
            if (lineEnd + 1 >= data.size) break
            val sizeHex = String(data, pos, lineEnd - pos, Charsets.US_ASCII).substringBefore(';').trim()
            val chunkSize = sizeHex.toIntOrNull(16) ?: break
            pos = lineEnd + 2
            if (chunkSize == 0) break
            if (pos + chunkSize > data.size) {
                out.write(data, pos, data.size - pos)
                break
            }
            out.write(data, pos, chunkSize)
            pos += chunkSize + 2
        }
        return out.toByteArray()
    }

    internal fun parseRegionsJson(json: String): BuiltinRegionsResult {
        val defaultRegion = extractJsonString(json, "default_region").ifEmpty { DEFAULT_REGION_ID }
        val wsPath = validPath(extractJsonString(json, "ws_path"))

        val regionsKeyIdx = json.indexOf("\"regions\"")
        val regions = mutableListOf<BuiltinRegion>()
        if (regionsKeyIdx >= 0) {
            val arrStart = json.indexOf('[', regionsKeyIdx)
            val arrEnd = if (arrStart >= 0) findMatchingBracket(json, arrStart, '[', ']') else -1
            if (arrStart >= 0 && arrEnd > arrStart) {
                var pos = arrStart + 1
                while (pos < arrEnd) {
                    val objStart = json.indexOf('{', pos)
                    if (objStart < 0 || objStart >= arrEnd) break
                    val objEnd = findMatchingBracket(json, objStart, '{', '}')
                    if (objEnd < 0 || objEnd > arrEnd) break
                    val obj = json.substring(objStart, objEnd + 1)
                    val id = extractJsonString(obj, "id")
                    if (id.isNotEmpty()) {
                        val name = extractJsonString(obj, "name").ifEmpty { id }
                        val nameZh = extractJsonString(obj, "name_zh").ifEmpty { name }
                        val iface = extractJsonString(obj, "interface")
                        val available = extractJsonBoolean(obj, "available", defaultVal = true)
                        regions.add(
                            BuiltinRegion(
                                id = id,
                                name = name,
                                nameZh = nameZh,
                                iface = iface,
                                available = available
                            )
                        )
                    }
                    pos = objEnd + 1
                }
            }
        }
        if (regions.isEmpty()) {
            return BuiltinRegionsResult(ok = false, error = "No regions in server response")
        }
        return BuiltinRegionsResult(
            ok = true,
            defaultRegion = defaultRegion,
            wsPath = wsPath,
            regions = regions,
            rawJson = json
        )
    }

    private fun findMatchingBracket(s: String, openIdx: Int, openCh: Char, closeCh: Char): Int {
        var depth = 0
        var inString = false
        var escaped = false
        for (i in openIdx until s.length) {
            val c = s[i]
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (c == '\\') {
                    escaped = true
                } else if (c == '"') {
                    inString = false
                }
            } else {
                when (c) {
                    '"' -> inString = true
                    openCh -> depth++
                    closeCh -> {
                        depth--
                        if (depth == 0) return i
                    }
                }
            }
        }
        return -1
    }

    private fun extractJsonString(obj: String, key: String): String {
        val needle = "\"$key\""
        var idx = obj.indexOf(needle)
        while (idx >= 0) {
            var p = idx + needle.length
            while (p < obj.length && obj[p].isWhitespace()) p++
            if (p < obj.length && obj[p] == ':') {
                p++
                while (p < obj.length && obj[p].isWhitespace()) p++
                if (p < obj.length && obj[p] == '"') {
                    val sb = StringBuilder()
                    p++
                    while (p < obj.length) {
                        val c = obj[p]
                        if (c == '\\' && p + 1 < obj.length) {
                            when (val n = obj[p + 1]) {
                                '"', '\\', '/' -> { sb.append(n); p += 2 }
                                'n' -> { sb.append('\n'); p += 2 }
                                'r' -> { sb.append('\r'); p += 2 }
                                't' -> { sb.append('\t'); p += 2 }
                                'u' -> {
                                    if (p + 5 < obj.length) {
                                        val code = obj.substring(p + 2, p + 6).toIntOrNull(16)
                                        if (code != null) {
                                            sb.append(code.toChar())
                                            p += 6
                                            continue
                                        }
                                    }
                                    sb.append(c); p++
                                }
                                else -> { sb.append(n); p += 2 }
                            }
                        } else if (c == '"') {
                            return sb.toString()
                        } else {
                            sb.append(c)
                            p++
                        }
                    }
                }
            }
            idx = obj.indexOf(needle, idx + needle.length)
        }
        return ""
    }

    private fun extractJsonBoolean(obj: String, key: String, defaultVal: Boolean): Boolean {
        val needle = "\"$key\""
        var idx = obj.indexOf(needle)
        while (idx >= 0) {
            var p = idx + needle.length
            while (p < obj.length && obj[p].isWhitespace()) p++
            if (p < obj.length && obj[p] == ':') {
                p++
                while (p < obj.length && obj[p].isWhitespace()) p++
                if (obj.startsWith("true", p)) return true
                if (obj.startsWith("false", p)) return false
            }
            idx = obj.indexOf(needle, idx + needle.length)
        }
        return defaultVal
    }
}

/**
 * Wraps an upgraded RFC 6455 WebSocket connection as a standard java.net.Socket so
 * SOCKS5/TLS/bidirectional relays can treat it transparently as a stream socket.
 */
internal class WssTunnelSocket(
    private val underlying: Socket
) : Socket() {

    private val writeLock = Any()
    private val rng = SecureRandom()
    private val rawIn = underlying.getInputStream()
    private val rawOut = underlying.getOutputStream()

    @Volatile
    private var closedFlag = false

    private val wsIn = object : InputStream() {
        private var currentFrameRemaining = 0L
        private var eof = false

        override fun read(): Int {
            val b = ByteArray(1)
            val n = read(b, 0, 1)
            return if (n <= 0) -1 else (b[0].toInt() and 0xFF)
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (true) {
                if (eof) return -1
                if (currentFrameRemaining > 0L) {
                    val toRead = minOf(len.toLong(), currentFrameRemaining).toInt()
                    val n = rawIn.read(b, off, toRead)
                    if (n < 0) {
                        eof = true
                        return -1
                    }
                    currentFrameRemaining -= n
                    return n
                }
                if (!readNextDataFrameHeader()) {
                    eof = true
                    return -1
                }
            }
        }

        private fun readNextDataFrameHeader(): Boolean {
            while (true) {
                val b0 = rawIn.read()
                if (b0 < 0) return false
                val b1 = rawIn.read()
                if (b1 < 0) return false

                val opcode = b0 and 0x0F
                val masked = (b1 and 0x80) != 0
                var payloadLen = (b1 and 0x7F).toLong()
                when (payloadLen) {
                    126L -> {
                        val ext = readExactRaw(2)
                        payloadLen = (((ext[0].toInt() and 0xFF) shl 8) or (ext[1].toInt() and 0xFF)).toLong()
                    }
                    127L -> {
                        val ext = readExactRaw(8)
                        payloadLen = 0L
                        for (i in 0 until 8) {
                            payloadLen = (payloadLen shl 8) or (ext[i].toLong() and 0xFFL)
                        }
                    }
                }
                val maskKey = if (masked) readExactRaw(4) else null

                when (opcode) {
                    0x00, 0x01, 0x02 -> { // Continuation / Text / Binary data
                        if (masked) {
                            // RFC 6455 servers never mask frames, handle defensively if encountered
                            throw IOException("Unexpected masked server WebSocket frame")
                        }
                        if (payloadLen == 0L) continue
                        currentFrameRemaining = payloadLen
                        return true
                    }
                    0x08 -> { // Close
                        val payload = if (payloadLen in 1..125) readExactRaw(payloadLen.toInt()) else ByteArray(0)
                        if (maskKey != null) unmaskInPlace(payload, maskKey)
                        runCatching { writeFrame(0x08, ByteArray(0), 0, 0) }
                        return false
                    }
                    0x09 -> { // Ping -> reply Pong
                        val payload = if (payloadLen in 1..125) readExactRaw(payloadLen.toInt()) else ByteArray(0)
                        if (maskKey != null) unmaskInPlace(payload, maskKey)
                        runCatching { writeFrame(0x0A, payload, 0, payload.size) }
                    }
                    0x0A -> { // Pong -> discard
                        if (payloadLen in 1..125) readExactRaw(payloadLen.toInt())
                    }
                    else -> {
                        // Skip unknown non-data frame
                        if (payloadLen > 0) {
                            var rem = payloadLen
                            val skipBuf = ByteArray(1024)
                            while (rem > 0) {
                                val n = rawIn.read(skipBuf, 0, minOf(skipBuf.size.toLong(), rem).toInt())
                                if (n < 0) return false
                                rem -= n
                            }
                        }
                    }
                }
            }
        }

        private fun readExactRaw(len: Int): ByteArray {
            val buf = ByteArray(len)
            var off = 0
            while (off < len) {
                val n = rawIn.read(buf, off, len - off)
                if (n < 0) throw EOFException("Unexpected EOF in WebSocket frame")
                off += n
            }
            return buf
        }

        private fun unmaskInPlace(buf: ByteArray, mask: ByteArray) {
            for (i in buf.indices) {
                buf[i] = (buf[i].toInt() xor mask[i % 4].toInt()).toByte()
            }
        }
    }

    private val wsOut = object : OutputStream() {
        override fun write(b: Int) {
            write(byteArrayOf(b.toByte()), 0, 1)
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            if (len <= 0) return
            writeFrame(0x02, b, off, len)
        }

        override fun flush() {
            synchronized(writeLock) {
                rawOut.flush()
            }
        }
    }

    private fun writeFrame(opcode: Int, data: ByteArray, off: Int, len: Int) {
        synchronized(writeLock) {
            if (closedFlag) throw IOException("WebSocket closed")
            val mask = ByteArray(4)
            rng.nextBytes(mask)

            val headerSize = when {
                len < 126 -> 2 + 4
                len <= 0xFFFF -> 4 + 4
                else -> 10 + 4
            }
            val frame = ByteArray(headerSize + len)
            frame[0] = (0x80 or (opcode and 0x0F)).toByte()
            var pos = 2
            when {
                len < 126 -> {
                    frame[1] = (0x80 or len).toByte()
                }
                len <= 0xFFFF -> {
                    frame[1] = (0x80 or 126).toByte()
                    frame[2] = ((len ushr 8) and 0xFF).toByte()
                    frame[3] = (len and 0xFF).toByte()
                    pos = 4
                }
                else -> {
                    frame[1] = (0x80 or 127).toByte()
                    val l = len.toLong()
                    for (i in 0 until 8) {
                        frame[2 + i] = ((l ushr (56 - i * 8)) and 0xFFL).toByte()
                    }
                    pos = 10
                }
            }
            System.arraycopy(mask, 0, frame, pos, 4)
            pos += 4
            for (i in 0 until len) {
                frame[pos + i] = (data[off + i].toInt() xor mask[i % 4].toInt()).toByte()
            }
            rawOut.write(frame)
            rawOut.flush()
        }
    }

    override fun getInputStream(): InputStream = wsIn
    override fun getOutputStream(): OutputStream = wsOut
    override fun setSoTimeout(timeout: Int) { underlying.soTimeout = timeout }
    override fun getSoTimeout(): Int = underlying.soTimeout
    override fun isClosed(): Boolean = closedFlag || underlying.isClosed
    override fun isConnected(): Boolean = underlying.isConnected
    override fun shutdownOutput() {
        // Half-close over WebSocket is handled by normal close; avoid UnsupportedOperationException.
    }

    override fun close() {
        if (!closedFlag) {
            closedFlag = true
            runCatching {
                synchronized(writeLock) {
                    val mask = ByteArray(4)
                    rng.nextBytes(mask)
                    rawOut.write(byteArrayOf(0x88.toByte(), 0x80.toByte(), mask[0], mask[1], mask[2], mask[3]))
                    rawOut.flush()
                }
            }
        }
        runCatching { underlying.close() }
    }
}
