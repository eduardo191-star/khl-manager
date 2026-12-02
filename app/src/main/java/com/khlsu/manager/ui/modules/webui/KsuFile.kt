package com.khlsu.manager.ui.modules.webui

import android.webkit.JavascriptInterface
import org.json.JSONArray
import java.io.File

/**
 * `io.File(path)` — Java-IO-style file operations executed through the root
 * shell, mirroring KernelSU's KsuIO FileInterface (webui/file/FileInterface.kt).
 *
 * Every predicate maps to a `test(1)` invocation; mutations to the matching
 * toybox command, so semantics (rc == 0) match java.io.File on a rooted box.
 */
class KsuFile internal constructor(
    private val root: RootCmd,
    private val path: String,
) {

    private val q: String = shellQuote(path)

    @JavascriptInterface
    fun exists(): Boolean = root.ok("test -e $q")

    @JavascriptInterface
    fun isFile(): Boolean = root.ok("test -f $q")

    @JavascriptInterface
    fun isDirectory(): Boolean = root.ok("test -d $q")

    @JavascriptInterface
    fun canRead(): Boolean = root.ok("test -r $q")

    @JavascriptInterface
    fun canWrite(): Boolean = root.ok("test -w $q")

    @JavascriptInterface
    fun canExecute(): Boolean = root.ok("test -x $q")

    @JavascriptInterface
    fun createNewFile(): Boolean = root.ok("test -e $q || { : > $q; }")

    @JavascriptInterface
    fun delete(): Boolean = root.ok("rm -f $q")

    @JavascriptInterface
    fun deleteRecursive(): Boolean = root.ok("rm -rf $q")

    @JavascriptInterface
    fun mkdir(): Boolean = root.ok("mkdir $q")

    @JavascriptInterface
    fun mkdirs(): Boolean = root.ok("mkdir -p $q")

    @JavascriptInterface
    fun renameTo(destPath: String): Boolean = root.ok("mv $q ${shellQuote(destPath)}")

    @JavascriptInterface
    fun list(): String = runCatching {
        val out = root.exec("ls -A $q 2>/dev/null").stdout
        JSONArray(out.lineSequence().filter { it.isNotEmpty() }.toList()).toString()
    }.getOrDefault("[]")

    @JavascriptInterface
    fun listFiles(): String = runCatching {
        val out = root.exec("ls -A $q 2>/dev/null").stdout
        val prefix = if (path.endsWith("/")) path else "$path/"
        JSONArray(out.lineSequence().filter { it.isNotEmpty() }.map { prefix + it }.toList())
            .toString()
    }.getOrDefault("[]")

    @JavascriptInterface
    fun length(): Long = statLong("%s")

    @JavascriptInterface
    fun lastModified(): Long = statLong("%Y")

    @JavascriptInterface
    fun setLastModified(time: Long): Boolean = root.ok("touch -d @$time $q")

    @JavascriptInterface
    fun getAbsolutePath(): String = File(path).absolutePath

    @JavascriptInterface
    fun getCanonicalPath(): String = runCatching { File(path).canonicalPath }.getOrDefault(path)

    @JavascriptInterface
    fun getParent(): String? = File(path).parent

    @JavascriptInterface
    fun getPath(): String = path

    @JavascriptInterface
    fun getName(): String = File(path).name

    @JavascriptInterface
    fun isHidden(): Boolean = File(path).isHidden

    @JavascriptInterface
    fun isBlock(): Boolean = root.ok("test -b $q")

    @JavascriptInterface
    fun isCharacter(): Boolean = root.ok("test -c $q")

    @JavascriptInterface
    fun isSymlink(): Boolean = root.ok("test -L $q")

    @JavascriptInterface
    fun createNewSymlink(target: String): Boolean =
        root.ok("ln -sf ${shellQuote(target)} $q")

    @JavascriptInterface
    fun createNewLink(existing: String): Boolean =
        root.ok("ln -f ${shellQuote(existing)} $q")

    @JavascriptInterface
    fun clear(): Boolean = root.ok(": > $q")

    @JavascriptInterface
    fun setReadOnly(): Boolean = root.ok("chmod a-w $q")

    @JavascriptInterface
    fun setReadable(readable: Boolean, ownerOnly: Boolean): Boolean =
        chmodBits("r", readable, ownerOnly)

    @JavascriptInterface
    fun setWritable(writable: Boolean, ownerOnly: Boolean): Boolean =
        chmodBits("w", writable, ownerOnly)

    @JavascriptInterface
    fun setExecutable(executable: Boolean, ownerOnly: Boolean): Boolean =
        chmodBits("x", executable, ownerOnly)

    @JavascriptInterface
    fun getFreeSpace(): Long = dfField(2)

    @JavascriptInterface
    fun getTotalSpace(): Long = dfField(0)

    @JavascriptInterface
    fun getUsableSpace(): Long = dfField(1)

    override fun toString(): String = path

    /** java.io.File-style chmod: +/- a permission bit for owner or everybody. */
    private fun chmodBits(bit: String, set: Boolean, ownerOnly: Boolean): Boolean {
        val who = if (ownerOnly) "u" else "a"
        val op = if (set) "+" else "-"
        return root.ok("chmod $who$op$bit $q")
    }

    /** `stat -c <fmt>` on the target; -1 when the file is missing. */
    private fun statLong(fmt: String): Long = runCatching {
        root.exec("stat -c $fmt $q 2>/dev/null").stdout.trim().toLongOrNull() ?: -1L
    }.getOrDefault(-1L)

    /**
     * `df -B1 <path>` → "fs total used avail ..." ; [field] selects
     * 0=total, 1=available-for-unprivileged, 2=free.
     */
    private fun dfField(field: Int): Long = runCatching {
        val line = root.exec("df -B1 $q 2>/dev/null").stdout
            .lineSequence().lastOrNull { it.isNotBlank() } ?: return -1L
        line.trim().split(Regex("\\s+")).getOrNull(field + 1)?.toLongOrNull() ?: -1L
    }.getOrDefault(-1L)
}
