package com.khlsu.manager.core.root

import com.khlsu.manager.core.shell.ShellResult

/**
 * Abstraction over "how to run something as root". Every feature depends on
 * this interface instead of on the concrete binary, which keeps the UI layer
 * testable and allows swapping the transport later.
 */
interface RootExecutor {

    /** Quick, cheap check: is a working root path available right now? */
    suspend fun isAvailable(): Boolean

    /** Run [command] as root and return its result. */
    suspend fun exec(command: String, timeoutSeconds: Int? = null): ShellResult

    /**
     * Run the full elevation chain (the khleak exploit). Long-running:
     * callers must surface progress, not call this from the main thread.
     */
    suspend fun elevate(onProgress: (String) -> Unit = {}): ShellResult

    /** Install (or refresh) the su wrapper exposed to other shells. */
    suspend fun installSu(): ShellResult

    /** Remove the su wrapper. */
    suspend fun removeSu(): ShellResult
}
