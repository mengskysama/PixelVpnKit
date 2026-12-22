package dev.pvk.pixelvpnkit.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.pvk.pixelvpnkit.data.AppConfig
import dev.pvk.pixelvpnkit.data.AppLog

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED || action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            val config = AppConfig.load(context)
            if (config.autoStartOnBoot) {
                AppLog.i("BootReceiver", "Auto-starting KeepAliveService on $action")
                KeepAliveService.startService(context)
            }
        }
    }
}
