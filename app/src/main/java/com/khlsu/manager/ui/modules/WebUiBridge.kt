package com.khlsu.manager.ui.modules

import android.app.Activity
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.widget.Toast
import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.ui.modules.webui.KsuIO
import com.khlsu.manager.ui.modules.webui.KsuPm
import com.khlsu.manager.ui.modules.webui.RootCmd
import org.json.JSONArray
import org.json.JSONObject

/**
 * JavaScript bridge exposed to module WebUIs as `window.ksu`, mirroring the
 * KernelSU manager API (WebViewInterface.kt) so modules written for KernelSU
 * run unmodified:
 *
 *   ksu.exec(cmd)                          -> stdout string
 *   ksu.exec(cmd, callbackName)            -> async callback(code, out, err)
 *   ksu.exec(cmd, options, callbackName)   -> options: {cwd, env{...}}
 *   ksu.spawn(cmd, argsJson, options, cb)  -> cb.stdout/stderr.emit('data'),
 *                                             cb.emit('exit'|'error', ...)
 *   ksu.toast(msg), ksu.fullScreen(bool), ksu.enableEdgeToEdge(bool)
 *   ksu.moduleInfo() -> JSON (moduleDir + module.prop keys)
 *   ksu.io()  -> root file API (File/FileInputStream/FileOutputStream/
 *                RandomAccessFile), version 1
 *   ksu.pm()  -> package API (listPackages/getPackagesInfo), version 1
 *   ksu.exit()
 */
class WebUiBridge(
    private val activity: Activity,
    private val webView: WebView,
    private val moduleId: String,
    rootExecutor: RootExecutor,
) {

    private val rootCmd = RootCmd(rootExecutor)
    private val ioImpl: KsuIO = KsuIO(rootCmd, activity.cacheDir)

    @JavascriptInterface
    fun exec(cmd: String): String =
        rootCmd.exec(cmd).stdout

    @JavascriptInterface
    fun exec(cmd: String, callbackFunc: String) {
        exec(cmd, null as String?, callbackFunc)
    }

    @JavascriptInterface
    fun exec(cmd: String, options: String?, callbackFunc: String) {
        val finalCommand = StringBuilder()
        applyOptions(finalCommand, options)
        finalCommand.append(cmd)
        val result = rootCmd.exec(finalCommand.toString())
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
        val result = rootCmd.exec(finalCommand.toString())
        postEmit(callbackFunc, "stdout", "data", JSONObject.quote(result.stdout))
        postEmit(callbackFunc, "stderr", "data", JSONObject.quote(result.stderr))
        postEmit(callbackFunc, "", "exit", result.code.toString())
        if (result.code != 0) {
            postEmit(
                callbackFunc,
                "",
                "error",
                "(function(){var e=new Error();e.exitCode=${result.code};e.message=" +
                    JSONObject.quote(result.stderr) + ";return e;})()",
            )
        }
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
        val dump = rootCmd.exec(
            "cat ${com.khlsu.manager.ui.modules.webui.shellQuote("$moduleDir/module.prop")} 2>/dev/null",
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
    fun listPackages(type: String): String =
        KsuPm(activity.applicationContext).listPackages(type)

    @Deprecated("Use ksu.pm().getPackagesInfo() instead")
    @JavascriptInterface
    fun getPackagesInfo(packageNamesJson: String): String =
        KsuPm(activity.applicationContext).getPackagesInfo(packageNamesJson)

    @JavascriptInterface
    fun io(): KsuIO = ioImpl

    @JavascriptInterface
    fun pm(): KsuPm = KsuPm(activity.applicationContext)

    @JavascriptInterface
    fun exit() {
        activity.finish()
    }

    /** Close every io() handle; call when the hosting activity is destroyed. */
    fun destroy() {
        ioImpl.destroy()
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
