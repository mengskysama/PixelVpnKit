package dev.pvk.pixelvpnkit.control

/**
 * Privileged / automated control plane for checking and healing VPN by Google
 * (com.google.android.apps.privacy.wildlife).
 */
interface RecoveryExecutor {
    val name: String
    fun isReady(): Boolean
    fun statusSummary(): String

    /**
     * Returns true if VPN by Google (wildlife) is confirmed active owner,
     * false if another VPN owns tun0 or none, or null if executor cannot inspect.
     */
    suspend fun isWildlifeVpnOwner(): Boolean?

    /**
     * Attempts soft recovery (e.g. clicking the Quick Settings tile if configured).
     */
    suspend fun softReconnect(tileComponent: String): Boolean

    /**
     * Disconnects VPN by Google idempotently (no-op if already disconnected).
     */
    suspend fun disconnectWildlife(tileComponent: String): Boolean = false

    /**
     * Attempts hard recovery / reconnect (e.g. `am force-stop com.google.android.apps.privacy.wildlife`
     * + tile toggle if needed).
     * NEVER disables Wi-Fi over Wi-Fi ADB!
     */
    suspend fun forceRestartWildlife(tileComponent: String): Boolean
}

data class QsTileStatus(
    val state: Int, // 0 = UNAVAILABLE, 1 = INACTIVE, 2 = ACTIVE
    val value: Boolean?,
    val secondaryLabel: String
) {
    val isReady: Boolean get() = state == 1 || state == 2
    val isActive: Boolean get() = state == 2 || value == true
}

object WildlifeConstants {
    const val PACKAGE_NAME = "com.google.android.apps.privacy.wildlife"
    const val DEFAULT_TILE_COMPONENT =
        "com.google.android.apps.privacy.wildlife/.quicksettings.WildlifeVpnTileService"

    fun parseWildlifeOwnerFromVpnManagement(dump: String): Boolean {
        val activePkg = Regex("""Active package name:\s*(\S+)""")
            .find(dump)?.groupValues?.getOrNull(1)
        val activeType = Regex("""Active vpn type:\s*(-?\d+)""")
            .find(dump)?.groupValues?.getOrNull(1)?.toIntOrNull()
        // On Android 12-17, disconnected wildlife still shows Active package name=wildlife with type=-1
        return activePkg == PACKAGE_NAME && (activeType == null || activeType >= 0)
    }

    fun parseTileComponentFromDumpsys(dump: String): String? {
        val regex = Regex("""(com\.google\.android\.apps\.privacy\.wildlife/[.\w$]+Tile[.\w$]*)""")
        return regex.find(dump)?.groupValues?.getOrNull(1)
    }

    fun parseTileServiceBound(dump: String): Boolean {
        return dump.contains("ConnectionRecord")
    }

    fun parseQsTileStatus(dump: String): QsTileStatus? {
        if (dump.isBlank()) return null
        val state = Regex("""(?:^|,|\s)state=(\d+)""")
            .find(dump)?.groupValues?.getOrNull(1)?.toIntOrNull() ?: return null
        val value = Regex("""(?:^|,|\s)value=(true|false)""")
            .find(dump)?.groupValues?.getOrNull(1)?.toBooleanStrictOrNull()
        val rawSec = Regex("""(?:^|,|\s)secondaryLabel=([^,\]]*)""")
            .find(dump)?.groupValues?.getOrNull(1)?.trim().orEmpty()
        val secondary = if (rawSec.equals("null", ignoreCase = true)) "" else rawSec
        return QsTileStatus(state = state, value = value, secondaryLabel = secondary)
    }

    fun isConnectingOrActiveSecondaryLabel(label: String): Boolean {
        val trimmed = label.trim()
        if (trimmed.isEmpty()) return false
        val lower = trimmed.lowercase()
        if (lower.contains("disconnect") ||
            lower.contains("pause") ||
            lower == "off" ||
            trimmed.contains("未连接") ||
            trimmed.contains("已断开") ||
            trimmed.contains("已暂停") ||
            trimmed.contains("已关闭")
        ) {
            return false
        }
        return trimmed.contains("连接") ||
            lower.contains("connect") ||
            lower == "on"
    }
}
