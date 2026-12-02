package com.khlsu.manager.core.modules

import android.content.Context
import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.root.RootPaths
import com.khlsu.manager.core.shell.ShellResult
import java.io.File
import java.util.zip.ZipFile

/**
 * Installs module zips with the same semantics as ksud's boot-mode install:
 *
 * 1. Validate module.prop and the module id inside the zip.
 * 2. Extract everything except META-INF to /data/adb/modules_update/<id>.
 * 3. Run customize.sh (if present) with the ksud-compatible environment
 *    (KSU, KSU_VER, MODPATH, ZIPFILE, OUTFD, NVBASE, BOOTMODE...).
 * 4. Touch the `update` flag and mirror module.prop into modules/<id>.
 *
 * The extraction happens in the app sandbox (readable zip) and is copied
 * into place with root, because /data/adb is root-only.
 */
class ModuleInstaller(
    private val context: Context,
    private val root: RootExecutor,
) {

    data class Validation(val id: String, val name: String, val prop: Map<String, String>)

    /** Extract module.prop from the zip and validate id/name/version. */
    fun validate(zipFile: File): Validation? = runCatching {
        ZipFile(zipFile).use { zip ->
            val entry = zip.getEntry(ModuleFlags.PROP_FILE) ?: return null
            val content = zip.getInputStream(entry).bufferedReader().use { it.readText() }
            val prop = ModulePropParser.parseValid(content) ?: return null
            Validation(prop["id"]!!.trim(), prop["name"] ?: prop["id"]!!, prop)
        }
    }.getOrNull()

    suspend fun install(zipFile: File, onLog: (String) -> Unit = {}): ShellResult {
        val validation = validate(zipFile)
            ?: return ShellResult.failure("invalid module zip")
        onLog("module id: ${validation.id}")

        val staging = File(context.cacheDir, "module-install").apply {
            deleteRecursively()
            mkdirs()
        }
        extractZip(zipFile, staging, onLog)

        val script = installScript(validation.id, staging.absolutePath)
        val scriptFile = File(context.cacheDir, "khl-install.sh").apply {
            writeText(script)
        }
        // Push staging + script somewhere root can read and run them.
        root.exec("mkdir -p ${RootPaths.STAGING_DIR}")
        root.exec("cp -r '${staging.absolutePath}' '${RootPaths.STAGING_DIR}/payload'")
        root.exec("cp '${scriptFile.absolutePath}' '${RootPaths.STAGING_DIR}/install.sh'")
        root.exec("chmod -R 755 '${RootPaths.STAGING_DIR}'")

        onLog("running installer as root")
        val result = root.exec(
            "sh '${RootPaths.STAGING_DIR}/install.sh'",
            timeoutSeconds = INSTALL_TIMEOUT_SECONDS,
        )
        onLog(result.output)
        root.exec("rm -rf '${RootPaths.STAGING_DIR}' '${scriptFile.absolutePath}'")
        staging.deleteRecursively()
        return result
    }

    private fun extractZip(zipFile: File, target: File, onLog: (String) -> Unit) {
        ZipFile(zipFile).use { zip ->
            val entries = zip.entries().asSequence()
                .filterNot { it.name.startsWith("META-INF/") }
            for (entry in entries) {
                val out = File(target, entry.name)
                if (entry.isDirectory) {
                    out.mkdirs()
                    continue
                }
                out.parentFile?.mkdirs()
                zip.getInputStream(entry).use { input ->
                    out.outputStream().use { output -> input.copyTo(output) }
                }
                if (out.extension == "sh") out.setExecutable(true)
            }
        }
        onLog("extracted ${target.walkTopDown().count()} files")
    }

    private fun installScript(moduleId: String, stagingPath: String): String = buildString {
        append("#!/system/bin/sh\n")
        append("set -e\n")
        append("PAYLOAD='${RootPaths.STAGING_DIR}/payload'\n")
        append("MODULEROOT=${RootPaths.MODULES_UPDATE_DIR}\n")
        append("MODPATH=\"\$MODULEROOT/$moduleId\"\n")
        append("ZIPFILE='${RootPaths.STAGING_DIR}/module.zip'\n")
        append("NVBASE=/data/adb\n")
        append("BOOTMODE=true\n")
        append("OUTFD=1\n")
        append("export KSU=true KSU_VER='${KsuCompat.KSU_VER}' KSU_VER_CODE='${KsuCompat.KSU_VER_CODE}'\n")
        append("export MAGISK_VER='${KsuCompat.MAGISK_VER}' MAGISK_VER_CODE='${KsuCompat.MAGISK_VER_CODE}'\n")
        append("rm -rf \"\$MODPATH\"\n")
        append("mkdir -p \"\$MODPATH\"\n")
        append("cp -r \"\$PAYLOAD/.\" \"\$MODPATH/\"\n")
        append("chmod -R 755 \"\$MODPATH\" 2>/dev/null || true\n")
        append("find \"\$MODPATH\" -type f -exec chmod 644 {} + 2>/dev/null || true\n")
        append("find \"\$MODPATH\" -name '*.sh' -exec chmod 755 {} + 2>/dev/null || true\n")
        append("if [ -f \"\$MODPATH/${ModuleFlags.CUSTOMIZE_SCRIPT}\" ]; then\n")
        append("  ui_print() { echo \"\$1\"; }\n")
        append("  abort() { echo \"! \$1\"; exit 1; }\n")
        append("  set_perm() { chown \"\$2:\$3\" \"\$1\"; chmod \"\$4\" \"\$1\"; [ -n \"\$5\" ] && chcon \"\$5\" \"\$1\" || chcon u:object_r:system_file:s0 \"\$1\"; return 0; }\n")
        append("  set_perm_recursive() { find \"\$1\" -type d -exec set_perm {} \$2 \$3 \$4 \$6 \\; ; find \"\$1\" -type f -exec set_perm {} \$2 \$3 \$5 \$6 \\; ; return 0; }\n")
        append("  mktouch() { mkdir -p \"\${1%/*}\"; [ -z \"\$2\" ] && touch \"\$1\" || echo \"\$2\" > \"\$1\"; chmod 644 \"\$1\"; }\n")
        append("  grep_prop() { local r=\$(sed -n \"s/^\$1=//p\" \"\$2\" 2>/dev/null | head -n 1); [ -z \"\$r\" ] && r=\$(getprop \"\$1\"); echo \"\$r\"; }\n")
        append("  . \"\$MODPATH/${ModuleFlags.CUSTOMIZE_SCRIPT}\"\n")
        append("fi\n")
        append("mkdir -p \"\$NVBASE/modules/$moduleId\"\n")
        append("touch \"\$NVBASE/modules/$moduleId/${ModuleFlags.UPDATE_FILE}\"\n")
        append("rm -f \"\$NVBASE/modules/$moduleId/${ModuleFlags.REMOVE_FILE}\" \"\$NVBASE/modules/$moduleId/${ModuleFlags.DISABLE_FILE}\"\n")
        append("cp -f \"\$MODPATH/${ModuleFlags.PROP_FILE}\" \"\$NVBASE/modules/$moduleId/${ModuleFlags.PROP_FILE}\"\n")
        append("echo 'module installed to modules_update (applies on next boot)'\n")
    }

    /** Compatibility constants module scripts rely on. */
    private object KsuCompat {
        const val KSU_VER = "khl-1.0.0"
        const val KSU_VER_CODE = "10000"
        const val MAGISK_VER = "27.0"
        const val MAGISK_VER_CODE = "27000"
    }

    companion object {
        const val INSTALL_TIMEOUT_SECONDS: Int = 120
    }
}
