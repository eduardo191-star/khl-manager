package com.khlsu.manager.ui.superuser

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.superuser.AppInfo
import com.khlsu.manager.core.superuser.RootRequest
import com.khlsu.manager.core.superuser.SuperuserPolicy
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class SuperuserUiState(
    val apps: List<AppInfo> = emptyList(),
    val policy: SuperuserPolicy = SuperuserPolicy(),
    val pendingRequests: List<RootRequest> = emptyList(),
    val query: String = "",
    val showOnlyAllowed: Boolean = false,
    val busy: Boolean = false,
    val message: String? = null,
) {
    val allowedPackages: Set<String>
        get() = policy.apps.filter { it.isAllow }.map { it.packageName }.toSet()

    val filteredApps: List<AppInfo>
        get() {
            val q = query.trim().lowercase()
            return apps
                .filter { if (showOnlyAllowed) it.packageName in allowedPackages else true }
                .filter { q.isEmpty() || it.label.lowercase().contains(q) || it.packageName.contains(q) }
        }
}

/** ViewModel behind the Superuser (app authorization) screen. */
class SuperuserViewModel(
    private val graph: KhlApp.Graph,
) : ViewModel() {

    private val _state = MutableStateFlow(SuperuserUiState())
    val state: StateFlow<SuperuserUiState> = _state.asStateFlow()

    init {
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            _state.value = _state.value.copy(busy = true)
            val apps = graph.listApps()
            val policy = graph.loadPolicy()
            val pending = graph.rootRequests.list()
            graph.log.append(
                LogManager.TAG_SUPERUSER,
                "loaded ${apps.size} apps, ${policy.apps.size} policy entries, " +
                    "${pending.size} pending requests",
            )
            _state.value = _state.value.copy(
                apps = apps,
                policy = policy,
                pendingRequests = pending,
                busy = false,
            )
        }
    }

    fun setQuery(query: String) {
        _state.value = _state.value.copy(query = query)
    }

    fun setShowOnlyAllowed(enabled: Boolean) {
        _state.value = _state.value.copy(showOnlyAllowed = enabled)
    }

    fun setDecision(app: AppInfo, allow: Boolean) {
        viewModelScope.launch {
            val (next, result) = graph.savePolicy.setDecision(_state.value.policy, app, allow)
            commit(next, result, "decision ${app.packageName}=${if (allow) "allow" else "deny"}")
        }
    }

    fun clearDecision(app: AppInfo) {
        viewModelScope.launch {
            val (next, result) = graph.savePolicy.clearDecision(_state.value.policy, app.packageName)
            commit(next, result, "clear ${app.packageName}")
        }
    }

    fun setDefaultPolicy(allow: Boolean) {
        viewModelScope.launch {
            val (next, result) = graph.savePolicy.setDefault(_state.value.policy, allow)
            commit(next, result, "default=${if (allow) "allow" else "deny"}")
        }
    }

    private suspend fun commit(policy: SuperuserPolicy, result: com.khlsu.manager.core.shell.ShellResult, what: String) {
        val ok = result.success
        graph.log.append(
            LogManager.TAG_SUPERUSER,
            if (ok) "policy saved after $what (${policy.apps.size} entries)"
            else "policy save failed after $what: ${result.output}",
        )
        _state.value = _state.value.copy(
            policy = if (ok) policy else _state.value.policy,
            busy = false,
            message = if (ok) null else result.output.takeLast(300),
        )
    }
}
