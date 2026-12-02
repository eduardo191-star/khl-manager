package com.khlsu.manager.core.settings

/** SharedPreferences keys, centralised to avoid string duplication. */
object SettingsKeys {
    const val FILE: String = "khlsu_settings"
    const val THEME_MODE: String = "theme_mode"
    const val DYNAMIC_COLOR: String = "dynamic_color"
    const val AUTO_ELEVATE: String = "auto_elevate"
    const val INSTALL_SU_ON_BOOT: String = "install_su_on_boot"
    const val BINARY_PATH_OVERRIDE: String = "binary_path_override"
    const val REQUEST_NOTIFICATIONS: String = "request_notifications"
}
