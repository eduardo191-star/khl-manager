package com.khlsu.manager.ui.logs

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.core.shell.Shell
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class LogsUiState(
    val appLog: String = "",
    val systemLog: String = "",
    val busy: Boolean = false,
)

/** ViewModel behind the Logs screen (app log + system logcat capture). */
class LogsViewModel(
    private val graph: KhlApp.Graph,
) : ViewModel() {

    private val _state = MutableStateFlow(LogsUiState())
    val state: StateFlow<LogsUiState> = _state.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true)
            val appLog = graph.log.read()
            val system = Shell.exec(
                "/system/bin/logcat",
                listOf("-d", "-t", "500", "-v", "brief", "KhlSU:V", "khleak:V", "rootd:V", "*:S"),
            )
            _state.value = _state.value.copy(
                appLog = appLog,
                systemLog = system.stdout.ifBlank { system.stderr },
                busy = false,
            )
        }
    }

    fun clearAppLog() {
        graph.log.clear()
        _state.value = _state.value.copy(appLog = "")
    }
}
