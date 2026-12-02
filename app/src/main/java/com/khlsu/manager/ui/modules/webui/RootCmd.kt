package com.khlsu.manager.ui.modules.webui

import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.shell.ShellResult
import kotlinx.coroutines.runBlocking

/**
 * Blocking root command runner for the synchronous JavaScript bridge.
 *
 * @JavascriptInterface methods run on WebView's dedicated JavaBridge thread,
 * so blocking there is safe and expected (KernelSU does the same with its
 * root shell).
 */
internal class RootCmd(private val executor: RootExecutor) {

    fun exec(command: String, timeoutSeconds: Int = DEFAULT_TIMEOUT_SECONDS): ShellResult =
        runBlocking { executor.exec(command, timeoutSeconds) }

    /** Run [command] and tell whether it exited 0. */
    fun ok(command: String): Boolean = exec(command).code == 0

    companion object {
        const val DEFAULT_TIMEOUT_SECONDS: Int = 20
    }
}

/** Single-quote [s] for safe use inside a root shell command. */
internal fun shellQuote(s: String): String = "'" + s.replace("'", "'\\''") + "'"
