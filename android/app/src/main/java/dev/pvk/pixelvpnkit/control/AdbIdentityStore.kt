package dev.pvk.pixelvpnkit.control

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class AdbIdentity(
    val privateKey: PrivateKey,
    val certificate: X509Certificate,
    val deviceName: String = "PixelVpnKit"
)

/**
 * Generates and persists an RSA-2048 private key + RFC 5280 self-signed X.509 v3 certificate
 * in pure Kotlin (zero heavy BouncyCastle X509 builder dependency).
 * Once paired with Android Wireless Debugging, this persistent identity stays trusted across reboots.
 */
object AdbIdentityStore {
    private const val DIR_NAME = "adb_identity"
    private const val KEY_FILE = "adbkey.pk8"
    private const val CERT_FILE = "adbcert.der"
    private const val PAIRED_FLAG = "paired.flag"

    fun loadOrCreate(baseDir: File): AdbIdentity {
        val dir = File(baseDir, DIR_NAME).apply { mkdirs() }
        val keyFile = File(dir, KEY_FILE)
        val certFile = File(dir, CERT_FILE)

        if (keyFile.exists() && certFile.exists()) {
            runCatching {
                val keySpec = PKCS8EncodedKeySpec(keyFile.readBytes())
                val privateKey = KeyFactory.getInstance("RSA").generatePrivate(keySpec)
                val cert = CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(certFile.readBytes())) as X509Certificate
                return AdbIdentity(privateKey, cert)
            }
        }

        val fresh = generateSelfSignedIdentity()
        keyFile.writeBytes(fresh.privateKey.encoded)
        runCatching {
            keyFile.setReadable(false, false)
            keyFile.setReadable(true, true)
            keyFile.setWritable(false, false)
            keyFile.setWritable(true, true)
        }
        certFile.writeBytes(fresh.certificate.encoded)
        return fresh
    }

    fun isPaired(baseDir: File): Boolean = File(File(baseDir, DIR_NAME), PAIRED_FLAG).exists()

    fun markPaired(baseDir: File, paired: Boolean) {
        val dir = File(baseDir, DIR_NAME).apply { mkdirs() }
        val flag = File(dir, PAIRED_FLAG)
        if (paired) {
            flag.writeText(System.currentTimeMillis().toString())
        } else {
            flag.delete()
        }
    }

    fun generateSelfSignedIdentity(commonName: String = "PixelVpnKit"): AdbIdentity {
        val kpg = KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048, SecureRandom())
        val keyPair = kpg.generateKeyPair()

        val nowMs = System.currentTimeMillis()
        val notBefore = Date(nowMs - 86_400_000L) // -1 day clock skew margin
        val notAfter = Date(nowMs + 25L * 365L * 86_400_000L) // +25 years
        val serial = BigInteger(62, SecureRandom()).abs().add(BigInteger.ONE)

        // OID 1.2.840.113549.1.1.11 = sha256WithRSAEncryption
        val sigAlgId = derSeq(
            derOid(intArrayOf(1, 2, 840, 113549, 1, 1, 11)),
            derNull()
        )
        // Subject / Issuer: CN=<commonName> (OID 2.5.4.3)
        val name = derSeq(
            derSet(
                derSeq(
                    derOid(intArrayOf(2, 5, 4, 3)),
                    derUtf8String(commonName)
                )
            )
        )
        val validity = derSeq(
            derGeneralizedTime(notBefore),
            derGeneralizedTime(notAfter)
        )
        val subjectPublicKeyInfo = keyPair.public.encoded // already X.509 SubjectPublicKeyInfo DER

        // TBSCertificate (v3: [0] EXPLICIT INTEGER 2)
        val tbsCert = derSeq(
            derExplicitTag(0, derInteger(BigInteger.valueOf(2))),
            derInteger(serial),
            sigAlgId,
            name,
            validity,
            name,
            subjectPublicKeyInfo
        )

        val signer = Signature.getInstance("SHA256withRSA")
        signer.initSign(keyPair.private)
        signer.update(tbsCert)
        val signatureBytes = signer.sign()

        val certDer = derSeq(
            tbsCert,
            sigAlgId,
            derBitString(signatureBytes)
        )

        val cert: Certificate = CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(certDer))
        return AdbIdentity(keyPair.private, cert as X509Certificate, commonName)
    }

    private fun derTlv(tag: Int, value: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(value.size + 6)
        out.write(tag)
        val len = value.size
        when {
            len < 0x80 -> out.write(len)
            len <= 0xFF -> {
                out.write(0x81)
                out.write(len)
            }
            len <= 0xFFFF -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((len ushr 16) and 0xFF)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(value)
        return out.toByteArray()
    }

    private fun derSeq(vararg elements: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        for (el in elements) body.write(el)
        return derTlv(0x30, body.toByteArray())
    }

    private fun derSet(vararg elements: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        for (el in elements) body.write(el)
        return derTlv(0x31, body.toByteArray())
    }

    private fun derExplicitTag(tagNum: Int, inner: ByteArray): ByteArray =
        derTlv(0xA0 or tagNum, inner)

    private fun derInteger(v: BigInteger): ByteArray = derTlv(0x02, v.toByteArray())

    private fun derNull(): ByteArray = byteArrayOf(0x05, 0x00)

    private fun derUtf8String(s: String): ByteArray = derTlv(0x0C, s.toByteArray(Charsets.UTF_8))

    private fun derBitString(bytes: ByteArray): ByteArray {
        val content = ByteArray(bytes.size + 1)
        content[0] = 0x00 // 0 unused bits
        System.arraycopy(bytes, 0, content, 1, bytes.size)
        return derTlv(0x03, content)
    }

    private fun derGeneralizedTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return derTlv(0x18, fmt.format(date).toByteArray(Charsets.US_ASCII))
    }

    private fun derOid(arcs: IntArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(arcs[0] * 40 + arcs[1])
        for (i in 2 until arcs.size) {
            var v = arcs[i]
            val tmp = ByteArray(5)
            var idx = 4
            tmp[idx] = (v and 0x7F).toByte()
            v = v ushr 7
            while (v > 0) {
                idx--
                tmp[idx] = ((v and 0x7F) or 0x80).toByte()
                v = v ushr 7
            }
            out.write(tmp, idx, 5 - idx)
        }
        return derTlv(0x06, out.toByteArray())
    }
}
