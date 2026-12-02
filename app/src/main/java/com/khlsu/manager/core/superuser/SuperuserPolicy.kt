package com.khlsu.manager.core.superuser

import kotlinx.serialization.Serializable

/**
 * One entry of the superuser policy: which app gets root, with which
 * restrictions. The file lives at /data/adb/khlsu/policy.json and is the
 * contract the rootd daemon will enforce (client uid → decision).
 */
@Serializable
data class PolicyEntry(
    val packageName: String,
    val uid: Int,
    val policy: String, // "allow" | "deny"
    val until: Long = 0, // epoch millis, 0 = forever
    val logging: Boolean = true,
    val notification: Boolean = true,
) {
    val isAllow: Boolean get() = policy == POLICY_ALLOW

    companion object {
        const val POLICY_ALLOW: String = "allow"
        const val POLICY_DENY: String = "deny"
    }
}

/** Root document of policy.json. */
@Serializable
data class SuperuserPolicy(
    val version: Int = 1,
    val defaultPolicy: String = PolicyEntry.POLICY_DENY,
    val apps: List<PolicyEntry> = emptyList(),
) {
    fun entryFor(packageName: String): PolicyEntry? =
        apps.firstOrNull { it.packageName == packageName }

    fun decisionFor(packageName: String): String =
        entryFor(packageName)?.policy ?: defaultPolicy

    fun withEntry(entry: PolicyEntry): SuperuserPolicy {
        val others = apps.filterNot { it.packageName == entry.packageName }
        return copy(apps = others + entry)
    }

    fun withoutEntry(packageName: String): SuperuserPolicy =
        copy(apps = apps.filterNot { it.packageName == packageName })
}
