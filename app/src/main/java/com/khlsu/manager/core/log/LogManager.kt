package com.khlsu.manager.core.log

import android.content.Context
import com.khlsu.manager.R
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * App-side log store. Every feature writes through here so the Logs screen
 * has a single source, with rotation handled in one place.
 */
class LogManager(private val context: Context) {

    private val file: File get() = File(context.filesDir, LOG_FILE_NAME)

    private val realMaxLines: Int by lazy {
        context.resources.getInteger(R.integer.log_max_lines)
    }

    private val format = SimpleDateFormat("MM-dd HH:mm:ss.SSS", Locale.US)

    @Synchronized
    fun append(tag: String, message: String) {
        runCatching {
            file.parentFile?.mkdirs()
            file.appendText("${format.format(Date())} [$tag] $message\n")
            trimIfNeeded()
        }
    }

    @Synchronized
    fun read(): String = runCatching {
        if (file.exists()) file.readText() else ""
    }.getOrDefault("")

    @Synchronized
    fun clear() {
        runCatching { file.delete() }
    }

    private fun trimIfNeeded() {
        val lines = file.readLines()
        if (lines.size > realMaxLines) {
            file.writeText(lines.takeLast(realMaxLines).joinToString("\n") + "\n")
        }
    }

    companion object {
        const val LOG_FILE_NAME: String = "khlsu.log"
        const val TAG_ROOT: String = "root"
        const val TAG_MODULES: String = "modules"
        const val TAG_SUPERUSER: String = "superuser"
        const val TAG_BOOT: String = "boot"
    }
}
