package com.khlsu.manager.ui.superuser

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.superuser.AppInfo
import com.khlsu.manager.core.superuser.PolicyEntry
import com.khlsu.manager.core.superuser.PolicyRepository
import com.khlsu.manager.core.superuser.SuperuserPolicy
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class SuperuserUiState(
    val apps: List<AppInfo> = emptyList(),
    val policy: SuperuserPolicy = SuperuserPolicy(),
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
            val apps = com.khlsu.manager.core.superuser.InstalledAppsProvider(
                graph.appContext,
            ).list()
            val policy = PolicyRepository(graph.root).load()
            graph.log.append(LogManager.TAG_SUPERUSER, "loaded ${apps.size} apps, ${policy.apps.size} policy entries")
            _state.value = _state.value.copy(apps = apps, policy = policy, busy = false)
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
            val entry = PolicyEntry(
                packageName = app.packageName,
                uid = app.uid,
                policy = if (allow) PolicyEntry.POLICY_ALLOW else PolicyEntry.POLICY_DENY,
            )
            val next = _state.value.policy.withEntry(entry)
            save(next)
        }
    }

    fun clearDecision(app: AppInfo) {
        viewModelScope.launch {
            save(_state.value.policy.withoutEntry(app.packageName))
        }
    }

    fun setDefaultPolicy(allow: Boolean) {
        viewModelScope.launch {
            save(
                _state.value.policy.copy(
                    defaultPolicy = if (allow) {
                        PolicyEntry.POLICY_ALLOW
                    } else {
                        PolicyEntry.POLICY_DENY
                    },
                ),
            )
        }
    }

    private suspend fun save(policy: SuperuserPolicy) {
        _state.value = _state.value.copy(busy = true)
        val result = PolicyRepository(graph.root).save(policy)
        val ok = result.success
        graph.log.append(
            LogManager.TAG_SUPERUSER,
            if (ok) "policy saved (${policy.apps.size} entries)" else "policy save failed: ${result.output}",
        )
        _state.value = _state.value.copy(
            policy = if (ok) policy else _state.value.policy,
            busy = false,
            message = if (ok) null else result.output.takeLast(300),
        )
    }
}
