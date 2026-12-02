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
 *   first; after that every command works again. Any previous instance is
 *   cleaned up first (`rootd-stop`, or `clean` as root when a daemon answers).
 * - On lagos the first elevation pass lands zero-cred (uid 0, no caps):
 *   kprobe_events is not writable for non-root uids, and the fake-cred
 *   (FULLCAP) path needs the kprobe oracle. As uid 0 the file is owner-writable
 *   again, so [elevate] runs a second fake-cred pass through su to upgrade
 *   the daemon to FULLCAP whenever CapEff is still zero.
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
            // Pre-clean: a leftover daemon or a stray elevation run would
            // fight this one over the same tracefs triggers, and the kernel
            // pressure budget is per boot. When a daemon is alive, `clean`
            // run as root kills every leftover khleak process (locker,
            // killer, holder, rootd itself) in one shot. Without a daemon
            // there is nothing we can kill from the app uid, so just try the
            // socket-based stop in case the daemon is wedged.
            onProgress("cleaning previous instances")
            if (isAvailable()) {
                runSu("'${binary()}' clean", timeoutSeconds = 60)
            } else {
                Shell.exec(
                    binary(),
                    listOf("rootd-stop"),
                    Shell.Options(timeoutSeconds = 20),
                )
            }

            // Cold boot: with SELinux Enforcing the app's own SELinux domain
            // (untrusted_app) cannot write tracefs at all, and the lagos
            // slide oracle needs the rss_stat trigger — so the exploit cannot
            // run from here until something with the shell context (adb,
            // revivir-root.sh via Termux:Boot) has flipped SELinux permissive
            // once. Fail fast with actionable guidance instead of a cryptic
            // EACCES cascade.
            if (Props.selinuxMode() == "Enforcing" && !tracefsTriggerWritable()) {
                return@withContext ShellResult(
                    code = 1,
                    stdout = "",
                    stderr = "SELinux Enforcing: en arranque en frío la app no puede " +
                        "escribir tracefs. Revive el root por adb shell " +
                        "(~/moto/revivir-root.sh o Termux:Boot); tras eso, " +
                        "Activar root funciona desde la app.",
                )
            }

            onProgress("running ${binary()} root --daemon")
            // The elevation chain takes ~1 minute on lagos; give it room.
            val first = Shell.exec(
                binary(),
                listOf("root", "--daemon", "--attempts", "8"),
                Shell.Options(timeoutSeconds = ELEVATE_TIMEOUT_SECONDS),
            )
            if (!first.success) return@withContext first

            // Stage 2 (FULLCAP upgrade): if the daemon came up zero-cred
            // (CapEff = 0), re-run fake-cred as uid 0, where kprobe_events is
            // owner-writable. The old daemon must die first so the new one
            // can bind the abstract socket; both steps share one su call so
            // we do not lose root between them.
            if (hasCapEff()) {
                onProgress("daemon already has FULLCAP")
                return@withContext first
            }
            onProgress("zero-cred daemon up; upgrading to FULLCAP via fake-cred")
            Shell.exec(
                binary(),
                listOf(
                    "su", "-c",
                    "'${binary()}' rootd-stop; sleep 1; " +
                        "'${binary()}' root --daemon --attempts 8",
                ),
                Shell.Options(timeoutSeconds = ELEVATE_TIMEOUT_SECONDS),
            )
        }

    /** True when the su child reports a non-zero CapEff (FULLCAP present). */
    private suspend fun hasCapEff(): Boolean = withContext(Dispatchers.IO) {
        val result = runSu("grep '^CapEff:' /proc/self/status", timeoutSeconds = 15)
        val hex = result.stdout
            .lineSequence()
            .firstOrNull { it.startsWith("CapEff:") }
            ?.substringAfter(':')
            ?.trim()
            ?: return@withContext false
        return@withContext (hex.toLongOrNull(16) ?: 0L) != 0L
    }

    /**
     * Probe for the rss_stat trigger: the one tracefs file the lagos exploit
     * needs. Writable from the app uid only when SELinux is permissive.
     */
    private fun tracefsTriggerWritable(): Boolean = try {
        java.io.RandomAccessFile(
            "/sys/kernel/tracing/events/kmem/rss_stat/trigger",
            "rw",
        ).use { true }
    } catch (_: Exception) {
        false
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
