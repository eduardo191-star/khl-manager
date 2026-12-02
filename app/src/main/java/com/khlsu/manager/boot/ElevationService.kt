package com.khlsu.manager.boot

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.khlsu.manager.R
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.modules.ModuleBootInstaller
import com.khlsu.manager.core.root.KhleakRootExecutor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Foreground service that runs the elevation chain once per boot. Uses the
 * shortService type: the elevation takes ~1 minute, well inside the ~3 min
 * short-service budget, and the system guarantees us the runtime for it.
 */
class ElevationService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val installSu = intent?.getBooleanExtra(EXTRA_INSTALL_SU, true) ?: true
        startForegroundNotification()
        val log = LogManager(this)
        val executor = KhleakRootExecutor(this)

        scope.launch {
            log.append(LogManager.TAG_BOOT, "elevation started (installSu=$installSu)")
            val elevate = executor.elevate { step -> log.append(LogManager.TAG_BOOT, step) }
            if (elevate.success) {
                if (installSu) {
                    val su = executor.installSu()
                    log.append(LogManager.TAG_BOOT, "su-install rc=${su.code}")
                }
                // Module lifecycle: applies staged updates, prunes removed
                // modules, magic-mounts system overlays, loads props and
                // runs post-fs-data/service scripts (ksud order).
                runCatching {
                    val boot = ModuleBootInstaller(this@ElevationService, executor)
                    boot.installScript()
                    boot.runBootSequence { stage, result ->
                        log.append(LogManager.TAG_BOOT, "modules[$stage] rc=${result.code}")
                    }
                }.onFailure {
                    log.append(LogManager.TAG_BOOT, "module boot failed: ${it.message}")
                }
                notifyResult(success = true)
                log.append(LogManager.TAG_BOOT, "elevation finished OK")
            } else {
                notifyResult(success = false)
                log.append(LogManager.TAG_BOOT, "elevation failed: ${elevate.output}")
            }
            stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    private fun startForegroundNotification() {
        val manager = getSystemService(NotificationManager::class.java)
        ensureChannel(manager)
        val notification = buildNotification(getString(R.string.boot_notification_elevating)).build()
        startForeground(
            NOTIFICATION_ID,
            notification,
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE,
        )
    }

    private fun notifyResult(success: Boolean) {
        val manager = getSystemService(NotificationManager::class.java)
        ensureChannel(manager)
        val text = if (success) {
            getString(R.string.boot_notification_success)
        } else {
            getString(R.string.boot_notification_failed)
        }
        val notification = buildNotification(text)
            .setOngoing(false)
            .setAutoCancel(true)
            .build()
        runCatching { manager.notify(NOTIFICATION_ID + 1, notification) }
    }

    private fun buildNotification(text: String): NotificationCompat.Builder =
        NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_khl)
            .setContentTitle(getString(R.string.boot_notification_title))
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)

    private fun ensureChannel(manager: NotificationManager) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    getString(R.string.boot_notification_channel),
                    NotificationManager.IMPORTANCE_LOW,
                ),
            )
        }
    }

    companion object {
        const val CHANNEL_ID: String = "khlsu_boot"
        const val NOTIFICATION_ID: Int = 1001
        const val EXTRA_INSTALL_SU: String = "install_su"

        /** Convenience for callers that already hold a Context. */
        fun start(context: Context, installSu: Boolean) {
            val intent = Intent(context, ElevationService::class.java).apply {
                putExtra(EXTRA_INSTALL_SU, installSu)
            }
            context.startForegroundService(intent)
        }
    }
}
