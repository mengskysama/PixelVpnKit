package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.control.AdbIdentityStore
import io.github.muntashirakon.crypto.spake2.Spake2Context
import io.github.muntashirakon.crypto.spake2.Spake2Role
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class AdbIdentityStoreTest {

    @Test
    fun pureJavaSpake2HandshakeDerivesIdenticalSharedKey() {
        val alice = Spake2Context(Spake2Role.Alice, "adb pair client".toByteArray(), "adb pair server".toByteArray())
        val bob = Spake2Context(Spake2Role.Bob, "adb pair server".toByteArray(), "adb pair client".toByteArray())
        try {
            val password = "123456".toByteArray()
            val aliceMsg = alice.generateMessage(password)
            val bobMsg = bob.generateMessage(password)
            assertEquals(Spake2Context.MAX_MSG_SIZE, aliceMsg.size)
            assertEquals(Spake2Context.MAX_MSG_SIZE, bobMsg.size)

            val aliceKey = alice.processMessage(bobMsg)
            val bobKey = bob.processMessage(aliceMsg)
            assertArrayEquals(aliceKey, bobKey)
        } finally {
            alice.destroy()
            bob.destroy()
        }
    }

    @Test
    fun generatesValidSelfSignedX509CertAndPersistsAcrossLoads() {
        val tempDir = Files.createTempDirectory("pvk-adb-id").toFile()
        try {
            assertFalse(AdbIdentityStore.isPaired(tempDir))

            val first = AdbIdentityStore.loadOrCreate(tempDir)
            // Verify certificate signature with its own RSA public key
            first.certificate.checkValidity()
            first.certificate.verify(first.certificate.publicKey)
            assertTrue(first.certificate.subjectX500Principal.name.contains("CN=PixelVpnKit"))

            // Reloading from disk must return the exact same key & certificate
            val reloaded = AdbIdentityStore.loadOrCreate(tempDir)
            assertEquals(first.certificate.serialNumber, reloaded.certificate.serialNumber)
            assertTrue(first.privateKey.encoded.contentEquals(reloaded.privateKey.encoded))

            AdbIdentityStore.markPaired(tempDir, true)
            assertTrue(AdbIdentityStore.isPaired(tempDir))
        } finally {
            tempDir.deleteRecursively()
        }
    }
}
