package com.khlsu.manager.domain.usecase.logs

import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.shell.Shell

/** Reads the app-side operation log. */
class ReadAppLogUseCase(private val log: LogManager) {

    operator fun invoke(): String = log.read()
}

/** Clears the app-side log. */
class ClearAppLogUseCase(private val log: LogManager) {

    operator fun invoke() = log.clear()
}

/** Captures the filtered system logcat (KhlSU/khleak/rootd tags). */
class CaptureSystemLogUseCase {

    suspend operator fun invoke(): String = kotlinx.coroutines.withContext(
        kotlinx.coroutines.Dispatchers.IO,
    ) {
        val result = Shell.exec(
            "/system/bin/logcat",
            listOf("-d", "-t", "500", "-v", "brief", "KhlSU:V", "khleak:V", "rootd:V", "*:S"),
        )
        result.stdout.ifBlank { result.stderr }
    }
}
