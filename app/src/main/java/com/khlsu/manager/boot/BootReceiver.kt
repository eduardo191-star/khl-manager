package com.khlsu.manager.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.settings.SettingsRepository

/**
 * Boot entry point: after BOOT_COMPLETED it starts the foreground service
 * that runs the elevation binary. Also reacts to app updates so the chain
 * re-establishes itself after a KhlSU upgrade.
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val settings = SettingsRepository(context).current()
        LogManager(context).append(LogManager.TAG_BOOT, "received $action")

        val shouldElevate = action == Intent.ACTION_MY_PACKAGE_REPLACED ||
            (action == Intent.ACTION_BOOT_COMPLETED && settings.autoElevate)
        if (!shouldElevate) return

        val service = Intent(context, ElevationService::class.java).apply {
            putExtra(ElevationService.EXTRA_INSTALL_SU, settings.installSuOnBoot)
        }
        runCatching {
            context.startForegroundService(service)
        }.onFailure {
            LogManager(context).append(LogManager.TAG_BOOT, "startForegroundService failed: ${it.message}")
        }
    }
}
