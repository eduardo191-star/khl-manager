package com.khlsu.manager.ui.modules

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.ViewGroup
import android.webkit.WebView
import android.webkit.WebViewSettings
import androidx.activity.ComponentActivity
import com.khlsu.manager.R
import com.khlsu.manager.core.root.RootPaths

/**
 * Hosts a module's WebUI (webroot/index.html) in a WebView with the same
 * `ksu` JavaScript bridge KernelSU modules expect, so existing module UIs
 * work unmodified.
 */
class WebUiActivity : ComponentActivity() {

    private var webView: WebView? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val moduleId = intent.getStringExtra(EXTRA_MODULE_ID) ?: return finish()

        val index = intent.getStringExtra(EXTRA_INDEX_PATH)
            ?: "${RootPaths.MODULES_DIR}/$moduleId/webroot/index.html"

        webView = WebView(this).apply {
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
            configureForModule()
            addJavascriptInterface(
                WebUiBridge(this@WebUiActivity, this, moduleId),
                BRIDGE_NAME,
            )
            loadUrl("file://$index")
        }
        setContentView(webView)
        title = moduleId
    }

    @SuppressLint("SetJavaScriptEnabled")
    private fun WebView.configureForModule() {
        with(settings) {
            javaScriptEnabled = true
            allowFileAccess = true
            allowFileAccessFromFileURLs = true
            allowUniversalAccessFromFileURLs = true
            domStorageEnabled = true
            cacheMode = android.webkit.WebSettings.LOAD_DEFAULT
        }
    }

    override fun onDestroy() {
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
