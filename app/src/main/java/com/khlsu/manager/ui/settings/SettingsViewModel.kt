package com.khlsu.manager.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.core.settings.Settings
import com.khlsu.manager.core.settings.ThemeMode
import kotlinx.coroutines.flow.StateFlow

/** ViewModel behind the Settings screen; thin passthrough to the graph. */
class SettingsViewModel(
    private val graph: KhlApp.Graph,
) : ViewModel() {

    val settings: StateFlow<Settings> = graph.settings.settings

    fun setThemeMode(mode: ThemeMode) =
        graph.settings.update { it.copy(themeMode = mode) }

    fun setDynamicColor(enabled: Boolean) =
        graph.settings.update { it.copy(dynamicColor = enabled) }

    fun setAutoElevate(enabled: Boolean) =
        graph.settings.update { it.copy(autoElevate = enabled) }

    fun setInstallSuOnBoot(enabled: Boolean) =
        graph.settings.update { it.copy(installSuOnBoot = enabled) }

    fun setRequestNotifications(enabled: Boolean) =
        graph.settings.update { it.copy(requestNotifications = enabled) }

    fun setBinaryPath(path: String) =
        graph.settings.update { it.copy(binaryPathOverride = path.trim()) }
}
