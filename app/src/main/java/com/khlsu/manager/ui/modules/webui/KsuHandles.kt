package com.khlsu.manager.ui.modules.webui

import android.util.Base64
import java.io.File

/**
 * Stream handles shared by the ksu.io interfaces. Reads go through
 * `tail | head | base64` in the root shell; writes buffer into a private
 * temp file and are flushed into the target with `cat` (one root exec per
 * flush), which keeps arbitrarily large payloads off the command line.
 */
internal const val KSU_IO_DEFAULT_CHUNK: Int = 8 * 1024
internal const val KSU_IO_MAX_CHUNK: Int = 64 * 1024

internal class KsuInHandle(private val root: RootCmd, val path: String) {
    var offset: Long = 0L
        private set
    private val q: String = shellQuote(path)

    /** Read up to [maxBytes] at the cursor; null when the file is unreadable. */
    fun read(maxBytes: Int): String? {
        val n = maxBytes.coerceIn(1, KSU_IO_MAX_CHUNK)
        val start = offset + 1 // tail -c is 1-based
        val b64 = root.exec(
            "tail -c +$start $q 2>/dev/null | head -c $n | base64",
        ).stdout.filter { it !in " \t\r\n" }
        if (b64.isEmpty()) return null // EOF (or unreadable)
        val bytes = runCatching { Base64.decode(b64, Base64.DEFAULT) }.getOrNull() ?: return null
        if (bytes.isEmpty()) return null
        offset += bytes.size
        return b64
    }

    fun available(): Long {
        val size = root.exec("stat -c %s $q 2>/dev/null").stdout.trim().toLongOrNull() ?: -1L
        return if (size < 0) -1L else (size - offset).coerceAtLeast(0L)
    }
}

internal class KsuOutHandle(
    private val root: RootCmd,
    val path: String,
    append: Boolean,
    cacheDir: File,
) {
    private val q: String = shellQuote(path)
    private val tmp: File = File.createTempFile("khlout", ".bin", cacheDir)
    private var pending: Boolean = false

    init {
        if (!append) root.exec(": > $q")
    }

    fun write(bytes: ByteArray): Boolean {
        runCatching {
            tmp.appendBytes(bytes)
            pending = true
        }.onFailure { return false }
        return true
    }

    fun writeByte(value: Int): Boolean = write(byteArrayOf(value.toByte()))

    /** Copy everything buffered so far into the target file. */
    fun flush(): Boolean {
        if (!pending) return true
        val ok = root.ok("cat ${shellQuote(tmp.absolutePath)} >> $q")
        if (ok) {
            tmp.writeBytes(ByteArray(0))
            pending = false
        }
        return ok
    }

    fun close(): Boolean {
        val ok = flush()
        tmp.delete()
        return ok
    }
}

internal class KsuRafHandle(
    private val root: RootCmd,
    val path: String,
    val writable: Boolean,
    private val cacheDir: File,
) {
    var offset: Long = 0L
    private val q: String = shellQuote(path)

    fun read(maxBytes: Int): String? {
        val n = maxBytes.coerceIn(1, KSU_IO_MAX_CHUNK)
        val start = offset + 1
        val b64 = root.exec(
            "tail -c +$start $q 2>/dev/null | head -c $n | base64",
        ).stdout.filter { it !in " \t\r\n" }
        if (b64.isEmpty()) return null
        val bytes = runCatching { Base64.decode(b64, Base64.DEFAULT) }.getOrNull() ?: return null
        if (bytes.isEmpty()) return null
        offset += bytes.size
        return b64
    }

    /** Overwrite in place at the cursor (dd conv=notrunc seek). */
    fun write(bytes: ByteArray): Boolean {
        if (!writable || bytes.isEmpty()) return false
        val tmp = File.createTempFile("khlraf", ".bin", cacheDir)
        try {
            tmp.writeBytes(bytes)
            val ok = root.ok(
                "cat ${shellQuote(tmp.absolutePath)} | dd of=$q bs=1 seek=$offset conv=notrunc 2>/dev/null",
            )
            if (ok) offset += bytes.size
            return ok
        } finally {
            tmp.delete()
        }
    }

    fun length(): Long =
        root.exec("stat -c %s $q 2>/dev/null").stdout.trim().toLongOrNull() ?: -1L
}

internal fun readBytesBE(b64: String, count: Int): Long? = runCatching {
    val bytes = Base64.decode(b64.filter { it !in " \t\r\n" }, Base64.DEFAULT)
    if (bytes.size < count) return null
    var v = 0L
    for (i in 0 until count) v = (v shl 8) or (bytes[i].toLong() and 0xFF)
    v
}.getOrNull()

internal fun writeBytesBE(value: Long, count: Int): ByteArray {
    val out = ByteArray(count)
    for (i in 0 until count) out[count - 1 - i] = (value ushr (8 * i)).toByte()
    return out
}
