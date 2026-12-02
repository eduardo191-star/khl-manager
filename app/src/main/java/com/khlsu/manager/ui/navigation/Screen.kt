package com.khlsu.manager.ui.navigation

import androidx.annotation.StringRes
import com.khlsu.manager.R

/** Top-level destinations shown in the bottom bar. */
enum class Screen(
    val route: String,
    @StringRes val labelRes: Int,
) {
    STATUS("status", R.string.nav_status),
    SUPERUSER("superuser", R.string.nav_superuser),
    MODULES("modules", R.string.nav_modules),
    LOGS("logs", R.string.nav_logs),
    SETTINGS("settings", R.string.nav_settings),
}
