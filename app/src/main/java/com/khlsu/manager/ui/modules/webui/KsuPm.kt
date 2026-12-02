package com.khlsu.manager.ui.modules.webui

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Process
import android.webkit.JavascriptInterface
import androidx.core.content.pm.PackageInfoCompat
import org.json.JSONArray
import org.json.JSONObject

/**
 * `ksu.pm()` — package queries for module WebUIs, mirroring KernelSU's
 * KsuPm (webui/pm/KsuPm.kt): multi-user aware (one entry per profile/uid),
 * sorted, with the same JSON field names so module code runs unmodified.
 */
class KsuPm(private val context: Context) {

    @JavascriptInterface
    fun version(): Int = KSU_PM_VERSION

    @JavascriptInterface
    fun listPackages(type: String): String {
        val names = sortedSetOf<String>()
        for (user in userProfiles()) {
            val pm = packageManagerFor(user)
            for (pkg in pm.getInstalledPackages(PackageManager.GET_META_DATA)) {
                val app = pkg.applicationInfo ?: continue
                val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val include = when (type.lowercase()) {
                    "system" -> isSystem
                    "user" -> !isSystem
                    else -> true
                }
                if (include) names.add(pkg.packageName)
            }
        }
        val array = JSONArray()
        for (name in names) array.put(name)
        return array.toString()
    }

    @JavascriptInterface
    fun getPackagesInfo(packageNamesJson: String): String {
        val wanted = JSONArray(packageNamesJson)
        val byPackage = HashMap<String, MutableList<Entry>>()
        val entries = ArrayList<Entry>(0)
        for (user in userProfiles()) {
            val pm = packageManagerFor(user)
            for (pkg in pm.getInstalledPackages(PackageManager.GET_META_DATA)) {
                val app = pkg.applicationInfo ?: continue
                entries.add(
                    Entry(
                        packageName = pkg.packageName,
                        versionName = pkg.versionName ?: "",
                        versionCode = PackageInfoCompat.getLongVersionCode(pkg),
                        label = runCatching { pm.getApplicationLabel(app).toString() }
                            .getOrDefault(pkg.packageName),
                        isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                        uid = app.uid,
                    ),
                )
            }
        }
        for (entry in entries) {
            byPackage.getOrPut(entry.packageName) { ArrayList() }.add(entry)
        }
        val array = JSONArray()
        for (i in 0 until wanted.length()) {
            val name = wanted.getString(i)
            val matches = byPackage[name].orEmpty().sortedBy { it.uid }
            if (matches.isEmpty()) {
                val error = JSONObject()
                error.put("packageName", name)
                error.put("error", "Package not found or inaccessible")
                array.put(error)
                continue
            }
            for (entry in matches) array.put(entry.toJson())
        }
        return array.toString()
    }

    private fun userProfiles(): List<Int> = runCatching {
        val um = context.getSystemService(Context.USER_SERVICE) as android.os.UserManager
        um.userProfiles.map { it.identifier }
    }.getOrDefault(listOf(Process.myUid() / 100000))

    private fun packageManagerFor(user: Int): PackageManager = context.packageManager

    private data class Entry(
        val packageName: String,
        val versionName: String,
        val versionCode: Long,
        val label: String,
        val isSystem: Boolean,
        val uid: Int,
    ) {
        fun toJson(): JSONObject = JSONObject().apply {
            put("packageName", packageName)
            put("versionName", versionName)
            put("versionCode", versionCode)
            put("appLabel", label)
            put("isSystem", isSystem)
            put("uid", uid)
            put("userId", uid / 100000)
        }
    }

    companion object {
        const val KSU_PM_VERSION: Int = 1
    }
}
