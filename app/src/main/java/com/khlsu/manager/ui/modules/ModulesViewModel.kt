package com.khlsu.manager.ui.modules

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.modules.Module
import com.khlsu.manager.domain.usecase.modules.InstallModuleUseCase
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class ModulesUiState(
    val modules: List<Module> = emptyList(),
    val busy: Boolean = false,
    val installingName: String? = null,
    val installLog: String = "",
    val message: String? = null,
)

/** ViewModel behind the Modules screen, driven by module use cases. */
class ModulesViewModel(
    private val graph: KhlApp.Graph,
) : ViewModel() {

    private val _state = MutableStateFlow(ModulesUiState())
    val state: StateFlow<ModulesUiState> = _state.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true)
            val modules = graph.listModules()
            _state.value = _state.value.copy(modules = modules, busy = false)
        }
    }

    fun setEnabled(module: Module, enabled: Boolean) {
        viewModelScope.launch {
            graph.changeModuleState(module, enabled)
            graph.log.append(LogManager.TAG_MODULES, "${module.id} enabled=$enabled")
            refresh()
        }
    }

    fun markRemove(module: Module, remove: Boolean) {
        viewModelScope.launch {
            graph.changeModuleState.invokeMarkRemove(module, remove)
            graph.log.append(LogManager.TAG_MODULES, "${module.id} remove=$remove")
            refresh()
        }
    }

    fun runAction(module: Module) {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true)
            val result = graph.runModuleAction(module)
            graph.log.append(LogManager.TAG_MODULES, "action ${module.id} rc=${result.code}")
            _state.value = _state.value.copy(busy = false, message = result.output.takeLast(400))
        }
    }

    fun installFromUri(uri: Uri) {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, installLog = "")
            when (val outcome = graph.installModule(uri) { line ->
                _state.value = _state.value.copy(installLog = _state.value.installLog + line + "\n")
            }) {
                is InstallModuleUseCase.Result.Invalid -> {
                    graph.log.append(LogManager.TAG_MODULES, "install rejected: ${outcome.reason}")
                    _state.value = _state.value.copy(busy = false, message = outcome.reason)
                }
                is InstallModuleUseCase.Result.Success -> {
                    graph.log.append(LogManager.TAG_MODULES, "install ${outcome.id} OK")
                    _state.value = _state.value.copy(
                        busy = false,
                        installingName = null,
                        message = outcome.log.takeLast(600),
                    )
                    refresh()
                }
                is InstallModuleUseCase.Result.Failed -> {
                    graph.log.append(LogManager.TAG_MODULES, "install failed: ${outcome.log}")
                    _state.value = _state.value.copy(
                        busy = false,
                        installingName = null,
                        message = outcome.log.takeLast(600),
                    )
                }
            }
        }
    }

    fun clearMessage() {
        _state.value = _state.value.copy(message = null)
    }
}
