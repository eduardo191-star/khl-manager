package com.khlsu.manager.ui.status

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.core.root.RootState
import com.khlsu.manager.core.shell.ShellResult
import com.khlsu.manager.core.system.SystemInfo
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class StatusUiState(
    val root: RootState = RootState(false, false, "", "unknown"),
    val system: SystemInfo? = null,
    val busy: Boolean = false,
    val message: String? = null,
)

/** ViewModel behind the Status screen. */
class StatusViewModel(
    private val graph: KhlApp.Graph,
) : ViewModel() {

    private val _state = MutableStateFlow(StatusUiState())
    val state: StateFlow<StatusUiState> = _state.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true)
            val rootState = graph.root.let { executor ->
                (executor as? KhleakRootExecutor)?.readState()
                    ?: RootState(false, false, "", "unknown")
            }
            _state.value = _state.value.copy(
                root = rootState,
                system = SystemInfo.collect(rootState.selinuxMode),
                busy = false,
            )
        }
    }

    fun activateRoot() {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, message = null)
            val result = graph.root.elevate()
            graph.log.append(TAG, "elevate rc=${result.code}")
            val executor = graph.root as KhleakRootExecutor
            val rootState = executor.readState()
            _state.value = _state.value.copy(
                busy = false,
                root = rootState,
                message = if (result.success) null else result.output.takeLast(400),
            )
        }
    }

    fun toggleSu(install: Boolean) {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, message = null)
            val result: ShellResult =
                if (install) graph.root.installSu() else graph.root.removeSu()
            graph.log.append(TAG, "su-toggle($install) rc=${result.code}")
            val executor = graph.root as KhleakRootExecutor
            _state.value = _state.value.copy(
                busy = false,
                root = executor.readState(),
                message = if (result.success) null else result.output.takeLast(400),
            )
        }
    }

    companion object {
        private const val TAG: String = com.khlsu.manager.core.log.LogManager.TAG_ROOT

        fun fromGraph(graph: KhlApp.Graph): StatusViewModel = StatusViewModel(graph)
    }
}
