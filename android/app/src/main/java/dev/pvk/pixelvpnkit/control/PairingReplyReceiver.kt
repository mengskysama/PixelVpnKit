package dev.pvk.pixelvpnkit.control

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.RemoteInput
import dev.pvk.pixelvpnkit.R
import dev.pvk.pixelvpnkit.data.AppLog
import dev.pvk.pixelvpnkit.data.RuntimeStateStore
import dev.pvk.pixelvpnkit.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Shizuku-style notification direct-reply pairing flow:
 * User opens Developer Options -> Wireless debugging -> "Pair device with pairing code",
 * pulls down the notification shade, and types the 6-digit code directly into this notification
 * without ever leaving the pairing dialog!
 */
class PairingReplyReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_PAIR_REPLY) return
        val remoteInput = RemoteInput.getResultsFromIntent(intent) ?: return
        val rawInput = remoteInput.getCharSequence(KEY_PAIRING_CODE)?.toString()?.trim().orEmpty()
        if (rawInput.isEmpty()) return

        val pendingResult = goAsync()
        val finished = AtomicBoolean(false)
        fun finishBroadcast() {
            if (finished.compareAndSet(false, true)) {
                runCatching { pendingResult.finish() }
            }
        }
        val appCtx = context.applicationContext
        val client = NativeWifiAdbClient.getInstance(appCtx)

        // Immediately replace the inline-reply spinner with visible progress feedback
        postResultNotification(
            appCtx,
            appCtx.getString(R.string.notif_pairing_title),
            appCtx.getString(R.string.notif_pairing_in_progress)
        )
        AppLog.i("WifiAdbPair", "Received pairing reply (len=${rawInput.length})")

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        // Guard against Android's 10s BroadcastReceiver ANR timeout
        scope.launch {
            delay(7_500L)
            finishBroadcast()
        }
        scope.launch {
            try {
                // Allow either "123456" (auto mDNS port) or "port:123456" / "port 123456"
                var manualPort: Int? = null
                var code = rawInput
                val parts = rawInput.split(':', ' ').map { it.trim() }.filter { it.isNotEmpty() }
                if (parts.size == 2 && parts[0].toIntOrNull() in 1024..65535) {
                    manualPort = parts[0].toInt()
                    code = parts[1]
                }

                // Wait briefly for mDNS pairing port if not yet discovered
                if (manualPort == null) {
                    client.startPairingDiscovery()
                    repeat(10) {
                        if (client.mdns.pairingEndpoint.value != null) return@repeat
                        delay(200)
                    }
                }

                val ep = client.mdns.pairingEndpoint.value
                val host = ep?.host ?: "127.0.0.1"
                val port = manualPort ?: ep?.port ?: 0
                if (port <= 0) {
                    postPairingNotification(
                        appCtx,
                        appCtx.getString(R.string.notif_pairing_port_missing_body)
                    )
                    return@launch
                }

                val result = client.pair(host, port, code)
                if (result.ok) {
                    client.stopPairingDiscovery()
                    client.startDiscovery()
                    RuntimeStateStore.update { it.copy(wifiAdbStatus = client.statusSummary()) }
                    (appCtx as dev.pvk.pixelvpnkit.App).proxyCoordinator.refresh()
                    postResultNotification(
                        appCtx,
                        appCtx.getString(R.string.notif_pairing_success_title),
                        result.message,
                        paired = true
                    )
                } else {
                    postPairingNotification(
                        appCtx,
                        appCtx.getString(R.string.notif_pairing_failed_body, result.message)
                    )
                }
            } catch (e: Exception) {
                AppLog.e("WifiAdbPair", "Notification pairing failed", e)
                postPairingNotification(
                    appCtx,
                    appCtx.getString(R.string.notif_pairing_failed_body, e.message ?: "Unknown error")
                )
            } finally {
                finishBroadcast()
            }
        }
    }

    companion object {
        const val ACTION_PAIR_REPLY = "dev.pvk.pixelvpnkit.ACTION_PAIR_REPLY"
        private const val KEY_PAIRING_CODE = "pairing_code"
        private const val CHANNEL_ID = "pvk_pairing_channel"
        private const val NOTIF_ID = 2002

        fun postPairingNotification(context: Context, statusText: String? = null) {
            ensureChannel(context)
            val remoteInput = RemoteInput.Builder(KEY_PAIRING_CODE)
                .setLabel(context.getString(R.string.notif_pairing_input_label))
                .build()

            val replyIntent = Intent(context, PairingReplyReceiver::class.java)
                .setAction(ACTION_PAIR_REPLY)
            val replyPendingIntent = PendingIntent.getBroadcast(
                context,
                NOTIF_ID,
                replyIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            )

            val replyAction = NotificationCompat.Action.Builder(
                R.drawable.ic_notification,
                context.getString(R.string.notif_pairing_action),
                replyPendingIntent
            )
                .addRemoteInput(remoteInput)
                .build()

            val body = statusText ?: context.getString(R.string.notif_pairing_body)

            val notification = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(context.getString(R.string.notif_pairing_title))
                .setContentText(body)
                .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .addAction(replyAction)
                .setAutoCancel(false)
                .build()

            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIF_ID, notification)
        }

        private fun postResultNotification(context: Context, title: String, message: String, paired: Boolean = false) {
            ensureChannel(context)
            val notification = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(R.drawable.ic_notification)
                .setContentTitle(title)
                .setContentText(message)
                .setStyle(NotificationCompat.BigTextStyle().bigText(message))
                .setAutoCancel(true)
            if (paired) {
                val openApp = PendingIntent.getActivity(
                    context,
                    NOTIF_ID,
                    Intent(context, MainActivity::class.java).addFlags(
                        Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
                    ),
                    PendingIntent.FLAG_IMMUTABLE
                )
                notification.setContentIntent(openApp).addAction(
                    R.drawable.ic_notification,
                    context.getString(R.string.notif_pairing_return_to_app),
                    openApp
                )
            }
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIF_ID, notification.build())
        }

        private fun ensureChannel(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                context.getString(R.string.notif_pairing_channel_name),
                NotificationManager.IMPORTANCE_HIGH
            )
            nm.createNotificationChannel(ch)
        }
    }
}
