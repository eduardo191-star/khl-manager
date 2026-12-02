package com.khlsu.manager.domain.usecase.superuser

import com.khlsu.manager.core.superuser.AppInfo
import com.khlsu.manager.core.superuser.InstalledAppsProvider
import com.khlsu.manager.core.superuser.PolicyEntry
import com.khlsu.manager.core.superuser.PolicyRepository
import com.khlsu.manager.core.superuser.SuperuserPolicy
import com.khlsu.manager.core.shell.ShellResult

/** Loads the persisted superuser policy from /data/adb/khlsu/policy.json. */
class LoadSuperuserPolicyUseCase(private val repository: PolicyRepository) {

    suspend operator fun invoke(): SuperuserPolicy = repository.load()
}

/** Persists a policy document after an allow/deny/default change. */
class SaveSuperuserPolicyUseCase(private val repository: PolicyRepository) {

    suspend operator fun invoke(policy: SuperuserPolicy): ShellResult = repository.save(policy)

    suspend fun setDecision(
        policy: SuperuserPolicy,
        app: AppInfo,
        allow: Boolean,
    ): Pair<SuperuserPolicy, ShellResult> {
        val entry = PolicyEntry(
            packageName = app.packageName,
            uid = app.uid,
            policy = if (allow) PolicyEntry.POLICY_ALLOW else PolicyEntry.POLICY_DENY,
        )
        val next = policy.withEntry(entry)
        return next to repository.save(next)
    }

    suspend fun clearDecision(
        policy: SuperuserPolicy,
        packageName: String,
    ): Pair<SuperuserPolicy, ShellResult> {
        val next = policy.withoutEntry(packageName)
        return next to repository.save(next)
    }

    suspend fun setDefault(
        policy: SuperuserPolicy,
        allow: Boolean,
    ): Pair<SuperuserPolicy, ShellResult> {
        val next = policy.copy(
            defaultPolicy = if (allow) PolicyEntry.POLICY_ALLOW else PolicyEntry.POLICY_DENY,
        )
        return next to repository.save(next)
    }
}

/** Lists installed apps for the authorization screen. */
class ListInstalledAppsUseCase(private val provider: InstalledAppsProvider) {

    suspend operator fun invoke(): List<AppInfo> = provider.list()
}
