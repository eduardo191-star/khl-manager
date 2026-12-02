package com.khlsu.manager.core.shell

import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/**
 * Single low-level process helper used by every component that spawns
 * commands (root executor, module installer, log collectors, property
 * readers). Centralising exec() here avoids fragmentation and gives one
 * place for timeouts and stream draining.
 */
object Shell {

    /** Default timeout for one command, in seconds. */
    const val DEFAULT_TIMEOUT_SECONDS: Int = 30

    data class Options(
        val timeoutSeconds: Int = DEFAULT_TIMEOUT_SECONDS,
        val workingDirectory: File? = null,
        val environment: Map<String, String> = emptyMap(),
    )

    /** Run [command] with [args] and drain stdout/stderr concurrently. */
    fun exec(
        command: String,
        args: List<String> = emptyList(),
        options: Options = Options(),
    ): ShellResult {
        val process = try {
            ProcessBuilder(listOf(command) + args).apply {
                options.workingDirectory?.let { directory(it) }
                environment().putAll(options.environment)
                redirectErrorStream(false)
            }.start()
        } catch (e: Exception) {
            return ShellResult.failure("exec $command: ${e.message}")
        }
        return await(process, options.timeoutSeconds)
    }

    /** Run a shell line through /system/bin/sh -c. */
    fun sh(command: String, options: Options = Options()): ShellResult =
        exec("/system/bin/sh", listOf("-c", command), options)

    private fun await(process: Process, timeoutSeconds: Int): ShellResult {
        val stdoutFuture = readAsync(process.inputStream)
        val stderrFuture = readAsync(process.errorStream)
        val finished = process.waitFor(timeoutSeconds.toLong(), TimeUnit.SECONDS)
        if (!finished) {
            process.destroyForcibly()
            return ShellResult.failure("timeout after ${timeoutSeconds}s")
        }
        return ShellResult(process.exitValue(), stdoutFuture.get(), stderrFuture.get())
    }

    private fun readAsync(stream: java.io.InputStream): CompletableFuture<String> =
        CompletableFuture.supplyAsync {
            runCatching { stream.bufferedReader().use { it.readText() } }.getOrElse { "" }
        }
}
