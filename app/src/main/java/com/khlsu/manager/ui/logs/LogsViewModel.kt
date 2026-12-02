package com.khlsu.manager.ui.logs

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class LogsUiState(
    val appLog: String = "",
    val systemLog: String = "",
    val busy: Boolean = false,
)

/** ViewModel behind the Logs screen, driven by log use cases. */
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
            val appLog = graph.readAppLog()
            val system = graph.captureSystemLog()
            _state.value = _state.value.copy(appLog = appLog, systemLog = system, busy = false)
        }
    }

    fun clearAppLog() {
        graph.clearAppLog()
        _state.value = _state.value.copy(appLog = "")
    }
}
