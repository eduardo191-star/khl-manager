package com.khlsu.manager.core.shell

/**
 * Result of a shell command execution. Shared by every feature area
 * (root, modules, superuser, logs) so error handling stays uniform.
 */
data class ShellResult(
    val code: Int,
    val stdout: String,
    val stderr: String,
) {
    val success: Boolean get() = code == 0

    /** Combined output, useful for logs and error surfaces. */
    val output: String
        get() = buildString {
            append(stdout)
            if (stderr.isNotBlank()) {
                if (isNotEmpty()) append('\n')
                append(stderr)
            }
        }

    companion object {
        fun failure(stderr: String): ShellResult = ShellResult(-1, "", stderr)
    }
}
