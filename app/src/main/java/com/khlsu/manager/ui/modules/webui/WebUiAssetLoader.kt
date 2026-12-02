package com.khlsu.manager.ui.modules.webui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.drawable.BitmapDrawable
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import java.io.ByteArrayInputStream

/**
 * Root-backed asset loader for module WebUIs — port of KernelSU's
 * SuFilePathHandler + WebViewHelper (mui.kernelsu.org):
 *
 * - The WebView loads https://mui.khlsu.local/index.html; every request to
 *   that virtual host is served by reading the file **through the root
 *   shell**, because the app sandbox cannot read /data/adb (DAC 0700) —
 *   plain file:// URLs would fail for every module webroot.
 * - Path traversal is blocked: the canonical path must stay inside the
 *   module's webroot.
 * - `ksu://icon/<packageName>` requests are answered with the app's icon
 *   as PNG, exactly like KernelSU's WebUI icon scheme.
 */
class WebUiAssetLoader(
    private val context: Context,
    private val webroot: String,
    private val root: RootCmd,
) : WebViewClient() {

    private val webrootCanonical: String =
        runCatching { java.io.File(webroot).canonicalPath }.getOrDefault(webroot)

    override fun shouldInterceptRequest(
        view: WebView,
        request: WebResourceRequest,
    ): WebResourceResponse? {
        val url = request.url
        if (url.scheme == "ksu") return serveIcon(url.path ?: "")
        if (url.host != HOST) return null

        val rel = url.path?.trimStart('/').orEmpty()
        val relative = if (rel.isEmpty()) "index.html" else rel
        return serveFile(relative)
    }

    /** Serve webroot/<relative> through the root shell. */
    fun serveFile(relative: String): WebResourceResponse {
        val target = java.io.File(webroot, relative)
        val canonical = runCatching { target.canonicalPath }.getOrDefault(target.path)
        if (canonical != webrootCanonical && !canonical.startsWith("$webrootCanonical/")) {
            return notFound()
        }
        var path = canonical
        if (root.ok("test -d ${shellQuote(path)}")) {
            path = "$path/index.html"
        }
        if (!root.ok("test -f ${shellQuote(path)}")) return notFound()

        val b64 = root.exec("base64 ${shellQuote(path)} 2>/dev/null").stdout
        val data = runCatching {
            android.util.Base64.decode(b64.filter { it !in " \t\r\n" }, android.util.Base64.DEFAULT)
        }.getOrNull() ?: return notFound()

        return WebResourceResponse(mimeFor(path), null, ByteArrayInputStream(data))
    }

    /** ksu://icon/<packageName> → PNG of the app icon (like KernelSU). */
    private fun serveIcon(path: String): WebResourceResponse? {
        val pkg = path.trimStart('/').substringBefore('/')
        if (pkg.isEmpty()) return null
        val drawable = runCatching {
            context.packageManager.getApplicationIcon(pkg)
        }.getOrNull() ?: return notFound()
        val bitmap = (drawable as? BitmapDrawable)?.bitmap ?: run {
            val size = 128
            val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            val canvas = android.graphics.Canvas(bmp)
            drawable.setBounds(0, 0, size, size)
            drawable.draw(canvas)
            bmp
        }
        val bytes = java.io.ByteArrayOutputStream().use { out ->
            bitmap.compress(Bitmap.CompressFormat.PNG, 100, out)
            out.toByteArray()
        }
        return WebResourceResponse("image/png", null, ByteArrayInputStream(bytes))
    }

    private fun notFound(): WebResourceResponse = WebResourceResponse(
        "text/plain",
        "utf-8",
        404,
        "Not Found",
        mapOf("Content-Type" to "text/plain"),
        ByteArrayInputStream("not found".toByteArray()),
    )

    companion object {
        const val HOST: String = "mui.khlsu.local"
        private val EXTRA_MIME = mapOf(
            "js" to "text/javascript",
            "mjs" to "text/javascript",
            "css" to "text/css",
            "html" to "text/html",
            "htm" to "text/html",
            "json" to "application/json",
            "svg" to "image/svg+xml",
            "wasm" to "application/wasm",
            "woff2" to "font/woff2",
            "woff" to "font/woff",
        )

        fun mimeFor(path: String): String {
            val ext = path.substringAfterLast('.', "").lowercase()
            EXTRA_MIME[ext]?.let { return it }
            val guessed = android.webkit.MimeTypeMap.getSingleton()
                .getMimeTypeFromExtension(ext)
            return guessed ?: "application/octet-stream"
        }

        /** URL a module WebUI should be loaded from. */
        fun indexUrl(relative: String = "index.html"): String =
            "https://$HOST/$relative"
    }
}
