package com.khlsu.manager.core.superuser

import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.root.RootPaths
import com.khlsu.manager.core.shell.ShellResult

/** How a decision from the prompt is remembered. */
enum class GrantScope {
    /** Only answer this request; nothing is persisted. */
    ONCE,

    /** Persist an allow/deny valid for 10 minutes. */
    MINUTES_10,

    /** Persist until the user changes it (forever). */
    FOREVER,
}

/**
 * One pending superuser request written by rootd at
 * /data/adb/khlsu/requests/<cookie>.req (see docs/API.md).
 */
data class RootRequest(
    val cookie: String,
    val uid: Int,
    val pid: Int,
    val packageName: String,
    val command: String,
)

/**
 * Manager side of the interactive grant protocol: lists pending requests
 * and answers them by writing <cookie>.rsp through root. Persisting the
 * decision (when the user picks a remember scope) goes through
 * [PolicyRepository] so the daemon's policy.vmap stays in sync.
 */
class RootRequestRepository(
    private val root: RootExecutor,
    private val policyRepository: PolicyRepository,
) {

    /** Requests currently waiting for an answer (oldest first). */
    suspend fun list(): List<RootRequest> {
        val listing = root.exec(
            "ls -1 '${RootPaths.REQUESTS_DIR}' 2>/dev/null | grep '\\.req\$'",
        )
        if (!listing.success) return emptyList()
        return listing.stdout.lines()
            .map { it.trim() }
            .filter { it.endsWith(".req") }
            .map { it.removeSuffix(".req") }
            .mapNotNull { read(it) }
            .sortedBy { it.cookie.substringAfterLast('_').toLongOrNull() ?: 0L }
    }

    private suspend fun read(cookie: String): RootRequest? {
        val dump = root.exec(
            "cat '${RootPaths.REQUESTS_DIR}/$cookie.req' 2>/dev/null",
        )
        if (!dump.success || dump.stdout.isBlank()) return null
        val fields = mutableMapOf<String, String>()
        for (line in dump.stdout.lines()) {
            val idx = line.indexOf('=')
            if (idx > 0) fields[line.substring(0, idx)] = line.substring(idx + 1)
        }
        return RootRequest(
            cookie = cookie,
            uid = fields["uid"]?.toIntOrNull() ?: -1,
            pid = fields["pid"]?.toIntOrNull() ?: -1,
            packageName = fields["package"].orEmpty(),
            command = fields["command"].orEmpty(),
        )
    }

    /**
     * Answers a pending request. [scope] != ONCE also persists the decision
     * in the policy so future requests from the same uid skip the prompt.
     */
    suspend fun respond(
        request: RootRequest,
        allow: Boolean,
        scope: GrantScope,
    ): ShellResult {
        val answer = if (allow) "allow" else "deny"
        val rsp = "'${RootPaths.REQUESTS_DIR}/${request.cookie}.rsp'"
        val result = root.exec("printf '$answer\\n' > $rsp")
        if (!result.success) return result

        if (scope != GrantScope.ONCE) {
            val until = when (scope) {
                GrantScope.MINUTES_10 -> System.currentTimeMillis() + 10 * 60 * 1000L
                else -> 0L
            }
            val policy = policyRepository.load().withEntry(
                PolicyEntry(
                    packageName = request.packageName,
                    uid = request.uid,
                    policy = if (allow) PolicyEntry.POLICY_ALLOW else PolicyEntry.POLICY_DENY,
                    until = until,
                ),
            )
            policyRepository.save(policy)
        }
        return result
    }

    /** Removes request files older than the daemon timeout (stale). */
    suspend fun cleanup() {
        root.exec(
            "find '${RootPaths.REQUESTS_DIR}' -name '*.req' -mmin +2 -delete 2>/dev/null; " +
                "find '${RootPaths.REQUESTS_DIR}' -name '*.rsp' -mmin +2 -delete 2>/dev/null",
        )
    }
}
