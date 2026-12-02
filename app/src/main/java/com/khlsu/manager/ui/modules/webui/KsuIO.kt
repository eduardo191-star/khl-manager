package com.khlsu.manager.ui.modules.webui

import android.webkit.JavascriptInterface
import java.io.File
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * `ksu.io()` — root-privileged file API for module WebUIs, mirroring
 * KernelSU's KsuIO (webui/file/KsuIO.kt): Java-IO-style factories that
 * return handle strings instead of stream objects, with resource caps
 * (50 streams, 30 random-access handles) enforced per WebUI session.
 */
class KsuIO internal constructor(
    internal val rootCmd: RootCmd,
    internal val cacheDir: File,
) {

    internal val inStreams = ConcurrentHashMap<String, KsuInHandle>()
    internal val outStreams = ConcurrentHashMap<String, KsuOutHandle>()
    internal val rafHandles = ConcurrentHashMap<String, KsuRafHandle>()

    @JavascriptInterface
    fun version(): Int = VERSION

    @JavascriptInterface
    fun File(path: String): KsuFile = KsuFile(rootCmd, path)

    @JavascriptInterface
    fun FileInputStream(): KsuFileInputStream = KsuFileInputStream(this)

    @JavascriptInterface
    fun FileOutputStream(): KsuFileOutputStream = KsuFileOutputStream(this)

    @JavascriptInterface
    fun RandomAccessFile(): KsuRandomAccessFile = KsuRandomAccessFile(this)

    internal fun canOpenStream(): Boolean =
        inStreams.size + outStreams.size < MAX_OPEN_STREAMS

    internal fun canOpenRaf(): Boolean = rafHandles.size < MAX_RANDOM_ACCESS

    internal fun newId(): String = UUID.randomUUID().toString()

    /** Close every open handle; called when the hosting activity dies. */
    fun destroy() {
        for (id in outStreams.keys.toList()) outStreams.remove(id)?.close()
        inStreams.clear()
        rafHandles.clear()
    }

    companion object {
        const val VERSION: Int = 1
        const val MAX_OPEN_STREAMS: Int = 50
        const val MAX_RANDOM_ACCESS: Int = 30
    }
}

/** `io.FileInputStream()` — base64 chunk reader with a cursor per handle. */
class KsuFileInputStream internal constructor(private val io: KsuIO) {

    @JavascriptInterface
    fun open(path: String): String {
        if (!io.canOpenStream()) return ""
        val handle = KsuInHandle(io.rootCmd, path)
        if (handle.available() < 0) return ""
        val id = io.newId()
        io.inStreams[id] = handle
        return id
    }

    @JavascriptInterface
    fun read(id: String): String = read(id, KSU_IO_DEFAULT_CHUNK)

    @JavascriptInterface
    fun read(id: String, maxBytes: Int): String =
        io.inStreams[id]?.read(maxBytes) ?: ""

    @JavascriptInterface
    fun available(id: String): Long = io.inStreams[id]?.available() ?: -1L

    @JavascriptInterface
    fun close(id: String): Boolean = io.inStreams.remove(id) != null
}

/** `io.FileOutputStream()` — buffered writer flushed into place on flush/close. */
class KsuFileOutputStream internal constructor(private val io: KsuIO) {

    @JavascriptInterface
    fun open(path: String, append: Boolean): String {
        if (!io.canOpenStream()) return ""
        val handle = runCatching {
            KsuOutHandle(io.rootCmd, path, append, io.cacheDir)
        }.getOrNull() ?: return ""
        val id = io.newId()
        io.outStreams[id] = handle
        return id
    }

    @JavascriptInterface
    fun open(path: String): String = open(path, false)

    @JavascriptInterface
    fun write(id: String, base64: String): Boolean {
        val handle = io.outStreams[id] ?: return false
        val bytes = runCatching {
            android.util.Base64.decode(base64.filter { it !in " \t\r\n" }, android.util.Base64.DEFAULT)
        }.getOrNull() ?: return false
        return handle.write(bytes)
    }

    @JavascriptInterface
    fun writeByte(id: String, byte: Int): Boolean =
        io.outStreams[id]?.writeByte(byte) ?: false

    @JavascriptInterface
    fun flush(id: String): Boolean = io.outStreams[id]?.flush() ?: false

    @JavascriptInterface
    fun close(id: String): Boolean = io.outStreams.remove(id)?.close() ?: false
}

/** `io.RandomAccessFile()` — seek + read/write at an absolute offset. */
class KsuRandomAccessFile internal constructor(private val io: KsuIO) {

    @JavascriptInterface
    fun open(path: String, mode: String): String {
        if (!io.canOpenRaf()) return ""
        val writable = mode.contains("w")
        // Fail fast on read-only handles pointing at missing files.
        if (!writable && io.rootCmd.exec("test -f ${shellQuote(path)}").code != 0) {
            return ""
        }
        val id = io.newId()
        io.rafHandles[id] = KsuRafHandle(io.rootCmd, path, writable, io.cacheDir)
        return id
    }

    @JavascriptInterface
    fun seek(id: String, position: Long): Boolean {
        val handle = io.rafHandles[id] ?: return false
        if (position < 0) return false
        handle.offset = position
        return true
    }

    @JavascriptInterface
    fun readBytes(id: String, maxBytes: Int): String =
        io.rafHandles[id]?.read(maxBytes) ?: ""

    @JavascriptInterface
    fun writeBase64(id: String, base64: String): Boolean {
        val handle = io.rafHandles[id] ?: return false
        val bytes = runCatching {
            android.util.Base64.decode(base64.filter { it !in " \t\r\n" }, android.util.Base64.DEFAULT)
        }.getOrNull() ?: return false
        return handle.write(bytes)
    }

    @JavascriptInterface
    fun readByte(id: String): Int = typedRead(id, 1)?.toInt()?.and(0xFF) ?: -1

    @JavascriptInterface
    fun readShort(id: String): Int = typedRead(id, 2)?.toInt()?.toShort()?.toInt() ?: -1

    @JavascriptInterface
    fun readInt(id: String): Int = typedRead(id, 4)?.toInt() ?: -1

    @JavascriptInterface
    fun readLong(id: String): Long = typedRead(id, 8) ?: -1L

    @JavascriptInterface
    fun writeByte(id: String, value: Int): Boolean = typedWrite(id, value.toLong(), 1)

    @JavascriptInterface
    fun writeShort(id: String, value: Int): Boolean = typedWrite(id, value.toLong(), 2)

    @JavascriptInterface
    fun writeInt(id: String, value: Int): Boolean = typedWrite(id, value.toLong(), 4)

    @JavascriptInterface
    fun writeLong(id: String, value: Long): Boolean = typedWrite(id, value, 8)

    @JavascriptInterface
    fun length(id: String): Long = io.rafHandles[id]?.length() ?: -1L

    @JavascriptInterface
    fun close(id: String): Boolean = io.rafHandles.remove(id) != null

    private fun typedRead(id: String, count: Int): Long? {
        val b64 = io.rafHandles[id]?.read(count) ?: return null
        return readBytesBE(b64, count)
    }

    private fun typedWrite(id: String, value: Long, count: Int): Boolean {
        val handle = io.rafHandles[id] ?: return false
        return handle.write(writeBytesBE(value, count))
    }
}
