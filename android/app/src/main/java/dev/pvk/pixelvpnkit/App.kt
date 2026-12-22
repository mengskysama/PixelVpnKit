package dev.pvk.pixelvpnkit

import android.app.Application
import dev.pvk.pixelvpnkit.service.ProxyCoordinator
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.RuntimeStateStore

class App : Application() {
    internal val proxyCoordinator by lazy { ProxyCoordinator(this) }

    override fun onCreate() {
        super.onCreate()
        val cfg = AppConfig.load(this)
        proxyCoordinator.refresh()
        RuntimeStateStore.update {
            it.copy(
                keepaliveEnabled = cfg.keepaliveEnabled,
                appLayerProbeEnabled = cfg.appLayerProbeEnabled,
                strictVpnBinding = cfg.strictVpnBinding,
                socksPort = cfg.socksPort
            )
        }
        AppLog.i(
            "App",
            "PixelVpnKit initialized (v${BuildConfig.VERSION_NAME}, keepalive=${cfg.keepaliveEnabled}, appProbe=${cfg.appLayerProbeEnabled}, strictVpn=${cfg.strictVpnBinding})"
        )
    }
}
