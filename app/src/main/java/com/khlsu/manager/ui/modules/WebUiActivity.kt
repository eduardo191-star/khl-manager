package com.khlsu.manager.ui.modules

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.WebView
import androidx.activity.ComponentActivity
import com.khlsu.manager.core.root.RootPaths
import com.khlsu.manager.ui.modules.webui.RootCmd
import com.khlsu.manager.ui.modules.webui.WebUiAssetLoader

/**
 * Hosts a module's WebUI (webroot/) in a WebView with the same `ksu`
 * JavaScript bridge KernelSU modules expect.
 *
 * Assets are NOT loaded with file://: the app sandbox cannot read
 * /data/adb (root-only DAC), so requests to the virtual host
 * mui.khlsu.local are intercepted and served through the root shell —
 * the same architecture as KernelSU's SuFilePathHandler.
 */
class WebUiActivity : ComponentActivity() {

    private var bridge: WebUiBridge? = null
    private var webView: WebView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val moduleId = intent.getStringExtra(EXTRA_MODULE_ID) ?: return finish()

        val webroot = "${RootPaths.MODULES_DIR}/$moduleId/webroot"
        val index = intent.getStringExtra(EXTRA_INDEX_PATH) ?: "index.html"

        val rootExecutor =
            com.khlsu.manager.KhlApp.graph(application).root
        val loader = WebUiAssetLoader(this, webroot, RootCmd(rootExecutor))

        val newWebView = WebView(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            configureForModule()
            webViewClient = loader
        }
        val newBridge = WebUiBridge(this@WebUiActivity, newWebView, moduleId, rootExecutor)
        newWebView.addJavascriptInterface(newBridge, BRIDGE_NAME)
        bridge = newBridge
        webView = newWebView
        setContentView(newWebView)
        newWebView.loadUrl(WebUiAssetLoader.indexUrl(index))
        title = moduleId
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun WebView.configureForModule() {
        with(settings) {
            javaScriptEnabled = true
            domStorageEnabled = true
            cacheMode = android.webkit.WebSettings.LOAD_DEFAULT
            // The virtual host is our own root-served origin; keep file
            // access off so pages can only reach what the loader serves.
            allowFileAccess = false
            allowContentAccess = false
        }
    }

    override fun onDestroy() {
        bridge?.destroy()
        bridge = null
        webView?.destroy()
        webView = null
        super.onDestroy()
    }

    override fun onBackPressed() {
        val web = webView
        if (web?.canGoBack() == true) web.goBack() else super.onBackPressed()
    }

    companion object {
        const val BRIDGE_NAME: String = "ksu"
        const val EXTRA_MODULE_ID: String = "module_id"

        /** Path relative to the module webroot (default index.html). */
        const val EXTRA_INDEX_PATH: String = "index_path"

        fun start(context: Context, moduleId: String, indexPath: String? = null) {
            context.startActivity(
                Intent(context, WebUiActivity::class.java)
                    .putExtra(EXTRA_MODULE_ID, moduleId)
                    .putExtra(EXTRA_INDEX_PATH, indexPath),
            )
        }
    }
}
