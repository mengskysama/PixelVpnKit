package dev.pvk.pixelvpnkit

import dev.pvk.pixelvpnkit.control.AdbProxySettings
import dev.pvk.pixelvpnkit.control.GlobalProxyManager
import dev.pvk.pixelvpnkit.control.ProxyOwnership
import dev.pvk.pixelvpnkit.control.ProxySettings
import dev.pvk.pixelvpnkit.control.ProxyStatus
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GlobalProxyManagerTest {
    private val owner = object : ProxyOwnership { override var port = 0 }
    private val system = object : ProxySettings {
        var proxies: Set<String>? = emptySet()
        var clearWorks = true
        var setWorks = true
        var writes = 0

        override suspend fun read() = proxies
        override suspend fun set(port: Int): Boolean {
            assertEquals(port, owner.port)
            writes++
            if (setWorks) proxies = setOf("127.0.0.1:$port")
            return setWorks
        }

        override suspend fun clear(port: Int): Boolean {
            writes++
            if (clearWorks) proxies = emptySet()
            return true
        }
    }
    private val manager = GlobalProxyManager(owner, system)

    @Test
    fun unavailableAdbRetriesWithoutLosingOwnershipAfterRestart() = runBlocking {
        system.proxies = null
        assertEquals(ProxyStatus.UNKNOWN, manager.readStatus(18088))
        assertEquals(0, system.writes)
        system.proxies = emptySet()
        assertEquals(ProxyStatus.APPLIED, manager.setEnabled(18088, true))
        assertEquals(ProxyStatus.APPLIED, manager.readStatus(18088))
        assertEquals(1, system.writes)
        system.proxies = null
        assertFalse(manager.releaseOwned())
        assertEquals(18088, owner.port)
        val restarted = GlobalProxyManager(owner, system)
        system.proxies = setOf("127.0.0.1:18088")
        system.clearWorks = false
        assertFalse(restarted.releaseOwned())
        assertEquals(18088, owner.port)
        system.clearWorks = true
        assertTrue(restarted.releaseOwned())
        assertEquals(ProxyStatus.INACTIVE, restarted.readStatus(18088))
        assertEquals(0, owner.port)
    }

    @Test
    fun matchingProxyFromPreviousInstallationIsOnAndCanBeExplicitlyDisabled() = runBlocking {
        system.proxies = setOf("127.0.0.1:18088")
        assertEquals(ProxyStatus.APPLIED, manager.readStatus(18088))
        assertTrue(manager.releaseOwned())
        assertEquals(0, system.writes)
        assertEquals(ProxyStatus.INACTIVE, manager.setEnabled(18088, false))
        assertEquals(1, system.writes)
        assertEquals(0, owner.port)
    }

    @Test
    fun manualChangesSurviveShutdown() = runBlocking {
        manager.setEnabled(18088, true)
        system.proxies = setOf("other:8080")
        assertEquals(ProxyStatus.CONFLICT, manager.readStatus(18088))
        assertTrue(manager.releaseOwned())
        assertEquals(ProxyStatus.CONFLICT, manager.setEnabled(18088, false))
        assertEquals(ProxyStatus.CONFLICT, manager.setEnabled(18088, true))
        assertEquals(setOf("other:8080"), system.proxies)
        assertEquals(0, owner.port)
        assertEquals(1, system.writes)
    }

    @Test
    fun reportsTheReadbackWhenAChangeFailsOrTheSystemChangesItExternally() = runBlocking {
        system.setWorks = false
        assertEquals(ProxyStatus.INACTIVE, manager.setEnabled(18088, true))
        assertEquals(0, owner.port)
        system.proxies = setOf("127.0.0.1:18088")
        system.clearWorks = false
        assertEquals(ProxyStatus.APPLIED, manager.setEnabled(18088, false))
        system.proxies = emptySet()
        assertEquals(ProxyStatus.INACTIVE, manager.readStatus(18088))
        assertEquals(2, system.writes)
    }

    @Test
    fun readsAllGlobalProxyFieldsAndRejectsPartialOutput() {
        assertNull(AdbProxySettings.parse("null\nnull\n"))
        assertEquals(emptySet<String>(), AdbProxySettings.parse(":0\n\n0\n\n\n"))
        assertEquals(setOf("external"), AdbProxySettings.parse("null\nnull\nnull\nnull\nhttps://local/pac\n"))
        assertEquals(setOf("127.0.0.1:18088"), AdbProxySettings.parse(
            "127.0.0.1:18088\r\n127.0.0.1\r\n18088\r\nnull\r\nnull\r\n"
        ))
    }

    @Test
    fun clearCommandClearsStructuredProxyKeysAndIsIdempotent() {
        val clearCmd = AdbProxySettings.buildChangeCommand(18088, enable = false)
        assert(clearCmd.contains("case \"\$(settings get global http_proxy)\" in null|:0|''|127.0.0.1:18088)"))
        assert(clearCmd.contains("settings put global http_proxy :0"))
        assert(clearCmd.contains("settings delete global global_http_proxy_host >/dev/null"))
        assert(clearCmd.contains("settings delete global global_http_proxy_port >/dev/null"))
    }
}
