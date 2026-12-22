package dev.pvk.pixelvpnkit.data

import android.content.Context
import android.content.SharedPreferences
import dev.pvk.pixelvpnkit.proxy.BuiltinRegion
import dev.pvk.pixelvpnkit.proxy.WssSocks5Client
import java.util.UUID

internal const val DEFAULT_SOCKS5_USERNAME = "pvk"

internal fun generateSocks5Password(): String = UUID.randomUUID().toString().substringBefore('-')

enum class HandshakeUpstreamType {
    BUILTIN,
    SOCKS5
}

data class AppConfig(
    val listenHost: String = "0.0.0.0",
    val socksPort: Int = 10808,
    val authEnabled: Boolean = true,
    val username: String = DEFAULT_SOCKS5_USERNAME,
    val password: String = generateSocks5Password(),
    val strictVpnBinding: Boolean = true,
    val healthPort: Int = 18080,
    val healthEnabled: Boolean = true,
    val keepaliveEnabled: Boolean = false,
    val appLayerProbeEnabled: Boolean = true,
    val keepaliveIntervalSec: Int = FIXED_KEEPALIVE_INTERVAL_SEC,
    val udpIdleTimeoutSec: Int = 60,
    val wakeLockEnabled: Boolean = true,
    val autoStartOnBoot: Boolean = true,
    val wildlifeTileComponent: String = "",
    val handshakeLocalPort: Int = DEFAULT_HANDSHAKE_LOCAL_PORT,
    val handshakeUpstreamType: HandshakeUpstreamType = HandshakeUpstreamType.BUILTIN,
    val handshakeBuiltinRegion: String = "ca",
    val handshakeWsPath: String = WssSocks5Client.DEFAULT_WS_PATH,
    val handshakeUpstreamHost: String = "",
    val handshakeUpstreamPort: Int = 1080,
    val handshakeUpstreamUser: String = "",
    val handshakeUpstreamPass: String = ""
) {
    companion object {
        private const val PREF_NAME = "pvk_config"
        const val FIXED_KEEPALIVE_INTERVAL_SEC = 180
        const val DEFAULT_HANDSHAKE_LOCAL_PORT = 18088

        fun load(context: Context): AppConfig {
            val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            return fromPrefs(prefs)
        }

        @Synchronized
        fun fromPrefs(prefs: SharedPreferences): AppConfig {
            val password = prefs.getString("password", null) ?: generateSocks5Password().also {
                prefs.edit().putString("password", it).apply()
            }
            val hsTypeName = prefs.getString("handshake_upstream_type", HandshakeUpstreamType.BUILTIN.name)
                ?: HandshakeUpstreamType.BUILTIN.name
            val hsType = runCatching { HandshakeUpstreamType.valueOf(hsTypeName) }
                .getOrDefault(HandshakeUpstreamType.BUILTIN)
            return AppConfig(
                listenHost = prefs.getString("listen_host", "0.0.0.0") ?: "0.0.0.0",
                socksPort = prefs.getInt("socks_port", 10808).coerceIn(1024, 65535),
                authEnabled = prefs.getBoolean("auth_enabled", true),
                username = prefs.getString("username", DEFAULT_SOCKS5_USERNAME) ?: DEFAULT_SOCKS5_USERNAME,
                password = password,
                strictVpnBinding = prefs.getBoolean("strict_vpn_binding", true),
                healthPort = prefs.getInt("health_port", 18080).coerceIn(1024, 65535),
                healthEnabled = prefs.getBoolean("health_enabled", true),
                keepaliveEnabled = prefs.getBoolean("keepalive_enabled", false),
                appLayerProbeEnabled = prefs.getBoolean("app_layer_probe_enabled", true),
                keepaliveIntervalSec = FIXED_KEEPALIVE_INTERVAL_SEC,
                udpIdleTimeoutSec = prefs.getInt("udp_idle_timeout_sec", 60).coerceIn(15, 300),
                wakeLockEnabled = prefs.getBoolean("wake_lock_enabled", true),
                autoStartOnBoot = prefs.getBoolean("auto_start_on_boot", true),
                wildlifeTileComponent = prefs.getString("wildlife_tile_component", "") ?: "",
                handshakeLocalPort = prefs.getInt("handshake_local_port", DEFAULT_HANDSHAKE_LOCAL_PORT).coerceIn(1024, 65535),
                handshakeUpstreamType = hsType,
                handshakeBuiltinRegion = prefs.getString("handshake_builtin_region", "ca")
                    ?.trim()
                    ?.ifBlank { "ca" }
                    ?.let {
                        if (it.equals("us", ignoreCase = true)) {
                            "us-sjc"
                        } else {
                            it
                        }
                    }
                    ?: "ca",
                handshakeWsPath = prefs.getString("handshake_ws_path", null) ?: WssSocks5Client.DEFAULT_WS_PATH,
                handshakeUpstreamHost = prefs.getString("handshake_upstream_host", "") ?: "",
                handshakeUpstreamPort = prefs.getInt("handshake_upstream_port", 1080).coerceIn(1, 65535),
                handshakeUpstreamUser = prefs.getString("handshake_upstream_user", "") ?: "",
                handshakeUpstreamPass = prefs.getString("handshake_upstream_pass", "") ?: ""
            )
        }

        fun save(context: Context, config: AppConfig, saveRegion: Boolean = false) {
            val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            prefs.edit()
                .putString("listen_host", config.listenHost)
                .putInt("socks_port", config.socksPort)
                .putBoolean("auth_enabled", config.authEnabled)
                .putString("username", config.username)
                .putString("password", config.password)
                .putBoolean("strict_vpn_binding", config.strictVpnBinding)
                .putInt("health_port", config.healthPort)
                .putBoolean("health_enabled", config.healthEnabled)
                .putBoolean("keepalive_enabled", config.keepaliveEnabled)
                .putBoolean("app_layer_probe_enabled", config.appLayerProbeEnabled)
                .putInt("udp_idle_timeout_sec", config.udpIdleTimeoutSec)
                .putBoolean("wake_lock_enabled", config.wakeLockEnabled)
                .putBoolean("auto_start_on_boot", config.autoStartOnBoot)
                .putString("wildlife_tile_component", config.wildlifeTileComponent)
                .putInt("handshake_local_port", config.handshakeLocalPort)
                .putString("handshake_upstream_type", config.handshakeUpstreamType.name)
                .apply {
                    // The fallback ID is not a user selection. Let the first successful fetch choose a default.
                    if (saveRegion) putString("handshake_builtin_region", config.handshakeBuiltinRegion)
                }
                .putString("handshake_upstream_host", config.handshakeUpstreamHost)
                .putInt("handshake_upstream_port", config.handshakeUpstreamPort)
                .putString("handshake_upstream_user", config.handshakeUpstreamUser)
                .putString("handshake_upstream_pass", config.handshakeUpstreamPass)
                .apply()
        }

        fun loadCachedBuiltinRegions(context: Context): List<BuiltinRegion> {
            val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            val raw = prefs.getString("handshake_builtin_regions_json", "")?.trim().orEmpty()
            if (raw.isEmpty()) return emptyList()
            val parsed = runCatching { WssSocks5Client.parseRegionsJson(raw) }.getOrNull()
            return if (parsed?.ok == true) parsed.regions else emptyList()
        }

        fun saveCachedBuiltinRegions(context: Context, result: dev.pvk.pixelvpnkit.proxy.BuiltinRegionsResult) {
            if (!result.ok || result.rawJson.isBlank()) return
            val prefs = context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
            val edit = prefs.edit()
                .putString("handshake_builtin_regions_json", result.rawJson)
                .putString("handshake_ws_path", result.wsPath)
            if (!prefs.contains("handshake_builtin_region")) {
                val region = result.regions.firstOrNull { it.id == result.defaultRegion && it.available }
                    ?: result.regions.firstOrNull { it.available }
                if (region != null) edit.putString("handshake_builtin_region", region.id)
            }
            edit.apply()
        }
    }
}
