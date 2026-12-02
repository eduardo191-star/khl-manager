package com.khlsu.manager.core.settings

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Immutable snapshot of all user settings. */
data class Settings(
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val dynamicColor: Boolean = true,
    val autoElevate: Boolean = true,
    val installSuOnBoot: Boolean = true,
    val binaryPathOverride: String = "",
    val requestNotifications: Boolean = true,
)

/**
 * SharedPreferences-backed settings repository exposing a StateFlow so the
 * theme and root behaviour react immediately across screens.
 */
class SettingsRepository(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences(SettingsKeys.FILE, Context.MODE_PRIVATE)

    private val defaults = Settings(
        autoElevate = context.resources.getBoolean(
            com.khlsu.manager.core.settings.R.bool.default_auto_elevate_on_boot,
        ),
        installSuOnBoot = context.resources.getBoolean(
            com.khlsu.manager.core.settings.R.bool.default_install_su_on_boot,
        ),
        dynamicColor = context.resources.getBoolean(
            com.khlsu.manager.core.settings.R.bool.default_dynamic_color,
        ),
        requestNotifications = context.resources.getBoolean(
            com.khlsu.manager.core.settings.R.bool.default_request_notifications,
        ),
    )

    private val _settings = MutableStateFlow(read())
    val settings: StateFlow<Settings> = _settings.asStateFlow()

    fun current(): Settings = _settings.value

    fun update(transform: (Settings) -> Settings) {
        val next = transform(_settings.value)
        prefs.edit()
            .putString(SettingsKeys.THEME_MODE, next.themeMode.storageKey)
            .putBoolean(SettingsKeys.DYNAMIC_COLOR, next.dynamicColor)
            .putBoolean(SettingsKeys.AUTO_ELEVATE, next.autoElevate)
            .putBoolean(SettingsKeys.INSTALL_SU_ON_BOOT, next.installSuOnBoot)
            .putString(SettingsKeys.BINARY_PATH_OVERRIDE, next.binaryPathOverride)
            .putBoolean(SettingsKeys.REQUEST_NOTIFICATIONS, next.requestNotifications)
            .apply()
        _settings.value = next
    }

    private fun read(): Settings = Settings(
        themeMode = ThemeMode.fromKey(prefs.getString(SettingsKeys.THEME_MODE, null)),
        dynamicColor = prefs.getBoolean(SettingsKeys.DYNAMIC_COLOR, defaults.dynamicColor),
        autoElevate = prefs.getBoolean(SettingsKeys.AUTO_ELEVATE, defaults.autoElevate),
        installSuOnBoot = prefs.getBoolean(SettingsKeys.INSTALL_SU_ON_BOOT, defaults.installSuOnBoot),
        binaryPathOverride = prefs.getString(SettingsKeys.BINARY_PATH_OVERRIDE, "").orEmpty(),
        requestNotifications = prefs.getBoolean(SettingsKeys.REQUEST_NOTIFICATIONS, defaults.requestNotifications),
    )
}
