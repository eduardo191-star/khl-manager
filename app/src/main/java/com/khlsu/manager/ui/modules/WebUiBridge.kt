package com.khlsu.manager.ui.modules

import android.app.Activity
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.widget.Toast
import org.json.JSONArray
import org.json.JSONObject

/**
 * JavaScript bridge exposed to module WebUIs as `window.ksu`, mirroring the
 * KernelSU manager API (exec/spawn/toast/fullScreen/moduleInfo/listPackages
 * /getPackagesInfo/exit) so modules written for KernelSU run unmodified.
 *
 * exec() overloads:
 *   ksu.exec(cmd) -> stdout string
 *   ksu.exec(cmd, callbackName)            -> async callback(code, out, err)
 *   ksu.exec(cmd, options, callbackName)   -> options: {cwd, env{...}}
 * spawn(command, argsJson, options, callbackName) -> EventEmitter-style
 *   callbacks: callbackName.stdout.emit('data', ...), .emit('exit', code).
 */
class WebUiBridge(
    private val activity: Activity,
    private val webView: WebView,
    private val moduleId: String,
) {

    private val rootExecutor
        get() = com.khlsu.manager.KhlApp.graph(activity.application).root

    @JavascriptInterface
    fun exec(cmd: String): String =
        rootExecutor.exec(cmd).stdout

    @JavascriptInterface
    fun exec(cmd: String, callbackFunc: String) {
        exec(cmd, null as String?, callbackFunc)
    }

    @JavascriptInterface
    fun exec(cmd: String, options: String?, callbackFunc: String) {
        val finalCommand = StringBuilder()
        applyOptions(finalCommand, options)
        finalCommand.append(cmd)
        val result = rootExecutor.exec(finalCommand.toString())
        postCallback(
            callbackFunc,
            "(${result.code}, ${JSONObject.quote(result.stdout)}, ${JSONObject.quote(result.stderr)})",
        )
    }

    @JavascriptInterface
    fun spawn(command: String, args: String, options: String?, callbackFunc: String) {
        val finalCommand = StringBuilder()
        applyOptions(finalCommand, options)
        if (args.isNotEmpty()) {
            finalCommand.append(command).append(' ')
            val argsArray = JSONArray(args)
            for (i in 0 until argsArray.length()) {
                finalCommand.append(argsArray.getString(i)).append(' ')
            }
        } else {
            finalCommand.append(command)
        }
        val result = rootExecutor.exec(finalCommand.toString())
        postEmit(callbackFunc, "stdout", "data", JSONObject.quote(result.stdout))
        postEmit(callbackFunc, "stderr", "data", JSONObject.quote(result.stderr))
        postEmit(callbackFunc, "", "exit", result.code.toString())
    }

    @JavascriptInterface
    fun toast(msg: String) {
        webView.post {
            Toast.makeText(activity, msg, Toast.LENGTH_SHORT).show()
        }
    }

    @JavascriptInterface
    fun fullScreen(enable: Boolean) {
        activity.runOnUiThread {
            val window = activity.window
            if (enable) {
                androidx.core.view.WindowInsetsControllerCompat(window, window.decorView).apply {
                    hide(androidx.core.view.WindowInsetsCompat.Type.systemBars())
                    systemBarsBehavior =
                        androidx.core.view.WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                }
            } else {
                androidx.core.view.WindowInsetsControllerCompat(window, window.decorView)
                    .show(androidx.core.view.WindowInsetsCompat.Type.systemBars())
            }
        }
    }

    @JavascriptInterface
    fun enableEdgeToEdge(enable: Boolean) {
        fullScreen(enable)
    }

    @JavascriptInterface
    fun moduleInfo(): String {
        val info = JSONObject()
        val moduleDir = "${com.khlsu.manager.core.root.RootPaths.MODULES_DIR}/$moduleId"
        info.put("moduleDir", moduleDir)
        val dump = rootExecutor.exec(
            "cat '$moduleDir/module.prop' 2>/dev/null",
        ).stdout
        for (line in dump.lines()) {
            val idx = line.indexOf('=')
            if (idx > 0) {
                info.put(line.substring(0, idx).trim(), line.substring(idx + 1).trim())
            }
        }
        info.put("id", moduleId)
        return info.toString()
    }

    @Deprecated("Use ksu.pm().listPackages() instead")
    @JavascriptInterface
    fun listPackages(type: String): String {
        val pm = activity.packageManager
        val flags = android.content.pm.PackageManager.GET_META_DATA
        val array = JSONArray()
        for (pkg in pm.getInstalledPackages(flags)) {
            val app = pkg.applicationInfo ?: continue
            val isSystem = (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
            val include = when (type.lowercase()) {
                "system" -> isSystem
                "user" -> !isSystem
                else -> true
            }
            if (include) array.put(pkg.packageName)
        }
        return array.toString()
    }

    @Deprecated("Use ksu.pm().getPackagesInfo() instead")
    @JavascriptInterface
    fun getPackagesInfo(packageNamesJson: String): String {
        val pm = activity.packageManager
        val wanted = JSONArray(packageNamesJson)
        val array = JSONArray()
        for (i in 0 until wanted.length()) {
            val name = wanted.getString(i)
            val obj = JSONObject()
            obj.put("packageName", name)
            runCatching {
                val pkg = pm.getPackageInfo(name, android.content.pm.PackageManager.GET_META_DATA)
                val app = pkg.applicationInfo
                obj.put("versionName", pkg.versionName ?: "")
                obj.put(
                    "versionCode",
                    androidx.core.content.pm.PackageInfoCompat.getLongVersionCode(pkg),
                )
                obj.put("appLabel", pm.getApplicationLabel(app).toString())
                obj.put("uid", app.uid)
                obj.put(
                    "isSystem",
                    (app.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0,
                )
            }.onFailure {
                obj.put("error", "Package not found or inaccessible")
            }
            array.put(obj)
        }
        return array.toString()
    }

    @JavascriptInterface
    fun exit() {
        activity.finish()
    }

    private fun applyOptions(sb: StringBuilder, options: String?) {
        if (options.isNullOrBlank()) return
        runCatching {
            val opts = JSONObject(options)
            val cwd = opts.optString("cwd")
            if (cwd.isNotEmpty()) sb.append("cd $cwd; ")
            opts.optJSONObject("env")?.let { env ->
                for (key in env.keys()) {
                    sb.append("export $key=${env.getString(key)}; ")
                }
            }
        }
    }

    private fun postCallback(callbackFunc: String, invocation: String) {
        webView.post {
            webView.loadUrl(
                "javascript:(function(){try{$callbackFunc($invocation);}catch(e){console.error(e);}})();",
            )
        }
    }

    private fun postEmit(callbackFunc: String, channel: String, event: String, payload: String) {
        val target = if (channel.isEmpty()) callbackFunc else "$callbackFunc.$channel"
        webView.post {
            webView.loadUrl(
                "javascript:(function(){try{$target.emit('$event', $payload);}catch(e){console.error(e);}})();",
            )
        }
    }
}
