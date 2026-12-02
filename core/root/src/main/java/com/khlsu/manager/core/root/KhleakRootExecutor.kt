package com.khlsu.manager.core.root

import android.content.Context
import com.khlsu.manager.core.shell.Shell
import com.khlsu.manager.core.shell.ShellResult
import com.khlsu.manager.core.system.Props
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Root transport backed by the bundled khleak binary (libkhl.so).
 *
 * - Commands go through `libkhl.so su -c "<command>"`, which talks to the
 *   rootd daemon over its abstract socket.
 * - If the daemon is down, [elevate] runs the exploit (`root --daemon`)
 *   first; after that every command works again.
 */
class KhleakRootExecutor(
    private val context: Context,
    private val binaryOverride: () -> String? = { null },
) : RootExecutor {

    private fun binary(): String =
        RootPaths.effectiveBinary(context, binaryOverride()).absolutePath

    override suspend fun isAvailable(): Boolean = withContext(Dispatchers.IO) {
        val result = runSu("true", timeoutSeconds = 15)
        result.success
    }

    override suspend fun exec(command: String, timeoutSeconds: Int?): ShellResult =
        withContext(Dispatchers.IO) {
            runSu(command, timeoutSeconds ?: Shell.DEFAULT_TIMEOUT_SECONDS)
        }

    override suspend fun elevate(onProgress: (String) -> Unit): ShellResult =
        withContext(Dispatchers.IO) {
            onProgress("running ${binary()} root --daemon")
            // The elevation chain takes ~1 minute on lagos; give it room.
            Shell.exec(
                binary(),
                listOf("root", "--daemon", "--attempts", "8"),
                Shell.Options(timeoutSeconds = ELEVATE_TIMEOUT_SECONDS),
            )
        }

    override suspend fun installSu(): ShellResult = exec("${binary()} su-install")

    override suspend fun removeSu(): ShellResult = exec("${binary()} su-remove")

    /** Read the live daemon/binary state for the Status screen. */
    suspend fun readState(): RootState = withContext(Dispatchers.IO) {
        val alive = isAvailable()
        val version = if (alive) {
            runSu("'${binary()}' su -v 2>/dev/null || true", timeoutSeconds = 10).stdout
                .lineSequence().firstOrNull { it.isNotBlank() } ?: ""
        } else ""
        RootState(
            daemonAlive = alive,
            suInstalled = File(RootPaths.SU_WRAPPER_PATH).exists(),
            binaryVersion = version,
            selinuxMode = Props.selinuxMode(),
        )
    }

    private fun runSu(command: String, timeoutSeconds: Int): ShellResult =
        Shell.exec(
            binary(),
            listOf("su", "-c", command),
            Shell.Options(timeoutSeconds = timeoutSeconds),
        )

    companion object {
        const val ELEVATE_TIMEOUT_SECONDS: Int = 300
    }
}
