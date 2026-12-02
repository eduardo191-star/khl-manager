package com.khlsu.manager.superuser

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import com.khlsu.manager.R
import com.khlsu.manager.ui.superuser.RootRequestActivity

/**
 * Target of rootd's `am broadcast` when an unknown app requests root
 * (see docs/API.md). Root (uid 0) may address non-exported components, so
 * this receiver stays exported=false. It posts a high-priority heads-up
 * notification whose content intent opens the Magisk-style prompt; the
 * daemon waits for the answer file and denies on timeout.
 */
class RootRequestReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val cookie = intent.getStringExtra(EXTRA_COOKIE) ?: return
        val manager = context.getSystemService(NotificationManager::class.java)
        ensureChannel(context, manager)

        val contentIntent = PendingIntent.getActivity(
            context,
            cookie.hashCode(),
            RootRequestActivity.intent(context, cookie)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_khl)
            .setContentTitle(context.getString(R.string.request_notification_title))
            .setContentText(context.getString(R.string.request_notification_text))
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(contentIntent)

        // Full-screen intent: opens the prompt even over the lock screen
        // when the permission is granted; otherwise the heads-up tap does.
        builder.setFullScreenIntent(contentIntent, true)

        val notification: Notification = builder.build()
        manager.notify(cookie.hashCode(), notification)
    }

    private fun ensureChannel(context: Context, manager: NotificationManager?) {
        if (manager == null) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.request_channel),
                    NotificationManager.IMPORTANCE_HIGH,
                ),
            )
        }
    }

    companion object {
        const val CHANNEL_ID: String = "khlsu_requests"
        const val EXTRA_COOKIE: String = "cookie"
    }
}
