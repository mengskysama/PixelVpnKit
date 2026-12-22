package dev.pvk.pixelvpnkit.control

import android.content.ContentResolver
import android.database.ContentObserver
import android.provider.Settings

/** Read both the legacy proxy and the structured settings maintained by Android. */
internal class AdbProxySettings(
    private val resolver: ContentResolver,
    private val adb: NativeWifiAdbClient
) : ProxySettings {
    override suspend fun read(): Set<String>? {
        try {
            return parseValues(KEYS.map { Settings.Global.getString(resolver, it).orEmpty() })
        } catch (_: SecurityException) {
            // Fall back to the shell if a platform limits direct settings reads.
        }
        if (!adb.isPaired() && !adb.isConnected()) return null
        val output = adb.execShell(KEYS.joinToString(" && ") { "settings get global $it" })
            ?: return null
        return parse(output)
    }

    fun observe(observer: ContentObserver) {
        KEYS.forEach { resolver.registerContentObserver(Settings.Global.getUriFor(it), false, observer) }
    }

    override suspend fun set(port: Int) = change(port, enable = true)
    override suspend fun clear(port: Int) = change(port, enable = false)

    private suspend fun change(port: Int, enable: Boolean): Boolean =
        adb.execShell(buildChangeCommand(port, enable))?.trim()?.lines()?.lastOrNull()?.trim() == "PROXY_OK"

    companion object {
        private val KEYS = listOf(
            "http_proxy", "global_http_proxy_host", "global_http_proxy_port",
            "global_http_proxy_exclusion_list", "global_proxy_pac_url"
        )

        internal fun buildChangeCommand(port: Int, enable: Boolean): String {
            require(port in 1024..65535)
            val target = "127.0.0.1:$port"
            val allowed = if (enable) "null|:0|''" else "null|:0|''|$target"
            val host = if (enable) "null|''" else "null|''|127.0.0.1"
            val currentPort = if (enable) "null|''|0" else "null|''|0|$port"
            // Check again in the same shell immediately before writing. Never interpolate
            // a value read from Android into a command.
            val checks = listOf(allowed, host, currentPort, "null|''", "null|''")
            val guard = KEYS.zip(checks).joinToString(" ") { (key, values) ->
                "case \"\$(settings get global $key)\" in $values) ;; *) exit 1 ;; esac;"
            }
            val writeCmd = if (enable) {
                "settings put global http_proxy $target"
            } else {
                "settings put global http_proxy :0 && " +
                    "settings delete global global_http_proxy_host >/dev/null && " +
                    "settings delete global global_http_proxy_port >/dev/null"
            }
            return "$guard $writeCmd && echo PROXY_OK"
        }

        internal fun parse(output: String): Set<String>? {
            val lines = output.replace("\r", "").removeSuffix("\n").split('\n')
            if (lines.size != KEYS.size) return null
            return parseValues(lines)
        }

        private fun parseValues(values: List<String>): Set<String> {
            val (legacy, host, port, exclusions, pac) = values.map { it.trim().takeUnless { v -> v == "null" }.orEmpty() }
            return buildSet {
                if (legacy.isNotEmpty() && legacy != ":0") add(legacy)
                if (host.isNotEmpty() || (port.isNotEmpty() && port != "0")) add("$host:$port")
                if (exclusions.isNotEmpty() || pac.isNotEmpty()) add("external")
            }
        }
    }
}
