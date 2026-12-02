package com.khlsu.manager.core.modules

import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.root.RootPaths
import com.khlsu.manager.core.shell.ShellResult

/**
 * Reads the installed module list by shelling a small inspection script
 * through the root executor. The output uses ---MOD / ---FLAGS markers so
 * values with spaces survive the round trip.
 */
class ModuleRepository(private val root: RootExecutor) {

    suspend fun list(): List<Module> {
        val result = root.exec(inspectionScript())
        if (!result.success) return emptyList()
        return parseDump(result.output)
    }

    fun inspectionScript(): String = buildString {
        append("for d in ${RootPaths.MODULES_DIR}/*/; do ")
        append("[ -f \"\$d/${ModuleFlags.PROP_FILE}\" ] || continue; ")
        append("echo '---MOD'; cat \"\$d/${ModuleFlags.PROP_FILE}\"; ")
        append("echo '---FLAGS'; ")
        append("[ -f \"\$d/${ModuleFlags.DISABLE_FILE}\" ] && echo 'disabled=1'; ")
        append("[ -f \"\$d/${ModuleFlags.UPDATE_FILE}\" ] && echo 'update=1'; ")
        append("[ -f \"\$d/${ModuleFlags.REMOVE_FILE}\" ] && echo 'remove=1'; ")
        append("[ -d \"\$d/${ModuleFlags.WEBROOT_DIR}\" ] && echo 'web=1'; ")
        append("[ -f \"\$d/${ModuleFlags.ACTION_SCRIPT}\" ] && echo 'action=1'; ")
        append(
            "[ -d \"\$d/${ModuleFlags.SYSTEM_DIR}\" ] && ! [ -f \"\$d/${ModuleFlags.SKIP_MOUNT_FILE}\" ] && echo 'mount=1'; ",
        )
        append("done")
    }

    fun parseDump(dump: String): List<Module> {
        val modules = mutableListOf<Module>()
        var current = mutableMapOf<String, String>()
        var flags = mutableMapOf<String, String>()
        var inFlags = false
        var started = false

        fun flush() {
            val id = current["id"]?.trim().orEmpty()
            if (started && id.isNotEmpty()) {
                modules += toModule(current, flags)
            }
            current = mutableMapOf()
            flags = mutableMapOf()
            inFlags = false
        }

        for (raw in dump.lineSequence()) {
            val line = raw.trimEnd('\r')
            when {
                line == "---MOD" -> { flush(); started = true }
                line == "---FLAGS" -> inFlags = true
                line.isBlank() -> Unit
                else -> {
                    val (k, v) = splitKv(line)
                    if (inFlags) flags[k] = v else current[k] = v
                }
            }
        }
        flush()
        return modules
    }

    private fun splitKv(line: String): Pair<String, String> {
        val idx = line.indexOf('=')
        return if (idx <= 0) line to "" else line.substring(0, idx) to line.substring(idx + 1)
    }

    private fun toModule(props: Map<String, String>, flags: Map<String, String>): Module = Module(
        id = props["id"].orEmpty(),
        name = props["name"].orEmpty(),
        version = props["version"].orEmpty(),
        versionCode = props["versionCode"]?.toLongOrNull() ?: 0L,
        author = props["author"].orEmpty(),
        description = props["description"].orEmpty(),
        enabled = flags["disabled"] != "1",
        update = flags["update"] == "1",
        remove = flags["remove"] == "1",
        hasWebUi = flags["web"] == "1",
        hasAction = flags["action"] == "1",
        mountNeeded = flags["mount"] == "1",
    )

    suspend fun setEnabled(id: String, enabled: Boolean): ShellResult {
        val flag = "\"${RootPaths.MODULES_DIR}/$id/${ModuleFlags.DISABLE_FILE}\""
        val cmd = if (enabled) "rm -f $flag" else "touch $flag"
        return root.exec(cmd)
    }

    suspend fun markRemove(id: String, remove: Boolean): ShellResult {
        val flag = "\"${RootPaths.MODULES_DIR}/$id/${ModuleFlags.REMOVE_FILE}\""
        val cmd = if (remove) "touch $flag" else "rm -f $flag"
        return root.exec(cmd)
    }

    suspend fun runAction(id: String): ShellResult =
        root.exec(
            "cd \"${RootPaths.MODULES_DIR}/$id\" && sh ${ModuleFlags.ACTION_SCRIPT}",
            timeoutSeconds = 120,
        )

    /** Absolute path of a module's WebUI entry point, if present. */
    suspend fun webUiIndex(id: String): String? {
        val check = root.exec(
            "[ -f \"${RootPaths.MODULES_DIR}/$id/${ModuleFlags.WEBROOT_DIR}/index.html\" ] && echo yes",
        )
        return if (check.success && check.stdout.contains("yes")) {
            "${RootPaths.MODULES_DIR}/$id/${ModuleFlags.WEBROOT_DIR}/index.html"
        } else null
    }
}
