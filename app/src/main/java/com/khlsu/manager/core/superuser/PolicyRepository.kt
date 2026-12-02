package com.khlsu.manager.core.superuser

import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.root.RootPaths
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

/**
 * Persists the superuser policy to /data/adb/khlsu/policy.json through the
 * root executor. JSON is the single interchange format shared with the
 * (future) rootd enforcement hook, so both sides stay in sync.
 */
class PolicyRepository(private val root: RootExecutor) {

    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    suspend fun load(): SuperuserPolicy {
        val result = root.exec("cat '${RootPaths.POLICY_FILE}' 2>/dev/null")
        if (!result.success || result.stdout.isBlank()) return SuperuserPolicy()
        return runCatching {
            json.decodeFromString<SuperuserPolicy>(result.stdout)
        }.getOrDefault(SuperuserPolicy())
    }

    suspend fun save(policy: SuperuserPolicy): com.khlsu.manager.core.shell.ShellResult {
        val body = json.encodeToString(policy)
        val tmp = "${RootPaths.POLICY_FILE}.tmp"
        val cmds = listOf(
            "mkdir -p '${RootPaths.POLICY_DIR}'",
            "cat > '$tmp' <<'KHLSU_EOF'\n$body\nKHLSU_EOF",
            "mv '$tmp' '${RootPaths.POLICY_FILE}'",
            "chmod 644 '${RootPaths.POLICY_FILE}'",
        )
        return root.exec(cmds.joinToString(" && "))
    }
}
