package com.khlsu.manager.ui.modules

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.modules.Module
import com.khlsu.manager.core.modules.ModuleInstaller
import com.khlsu.manager.core.modules.ModuleRepository
import com.khlsu.manager.core.shell.ShellResult
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class ModulesUiState(
    val modules: List<Module> = emptyList(),
    val busy: Boolean = false,
    val installingName: String? = null,
    val installLog: String = "",
    val message: String? = null,
)

/** ViewModel behind the Modules screen. */
class ModulesViewModel(
    private val graph: KhlApp.Graph,
) : ViewModel() {

    private val repository by lazy { ModuleRepository(graph.root) }

    private val _state = MutableStateFlow(ModulesUiState())
    val state: StateFlow<ModulesUiState> = _state.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true)
            val modules = repository.list()
            _state.value = _state.value.copy(modules = modules, busy = false)
        }
    }

    fun setEnabled(module: Module, enabled: Boolean) {
        viewModelScope.launch {
            repository.setEnabled(module.id, enabled)
            graph.log.append(LogManager.TAG_MODULES, "${module.id} enabled=$enabled")
            refresh()
        }
    }

    fun markRemove(module: Module, remove: Boolean) {
        viewModelScope.launch {
            repository.markRemove(module.id, remove)
            graph.log.append(LogManager.TAG_MODULES, "${module.id} remove=$remove")
            refresh()
        }
    }

    fun runAction(module: Module) {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true)
            val result = repository.runAction(module.id)
            graph.log.append(LogManager.TAG_MODULES, "action ${module.id} rc=${result.code}")
            _state.value = _state.value.copy(busy = false, message = result.output.takeLast(400))
        }
    }

    /** Copies the SAF-picked zip into the app cache and installs it. */
    fun installFromUri(uri: Uri) {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true, installLog = "")
            val local = withContext(Dispatchers.IO) {
                val file = File(graph.appContext.cacheDir, "picked-module.zip")
                graph.appContext.contentResolver.openInputStream(uri)?.use { input ->
                    file.outputStream().use { output -> input.copyTo(output) }
                }
                file
            }
            val installer = ModuleInstaller(graph.appContext, graph.root)
            val validation = installer.validate(local)
            if (validation == null) {
                _state.value = _state.value.copy(
                    busy = false,
                    message = "invalid module zip",
                )
                return@launch
            }
            _state.value = _state.value.copy(installingName = validation.name)
            val result: ShellResult = installer.install(local) { line ->
                _state.value = _state.value.copy(installLog = _state.value.installLog + line + "\n")
            }
            graph.log.append(LogManager.TAG_MODULES, "install ${validation.id} rc=${result.code}")
            _state.value = _state.value.copy(
                busy = false,
                installingName = null,
                message = result.output.takeLast(600),
            )
            refresh()
        }
    }

    fun clearMessage() {
        _state.value = _state.value.copy(message = null)
    }
}
