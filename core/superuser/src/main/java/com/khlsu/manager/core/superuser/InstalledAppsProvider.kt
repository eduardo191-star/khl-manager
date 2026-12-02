package com.khlsu.manager.core.superuser

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** App row shown on the Superuser screen. */
data class AppInfo(
    val packageName: String,
    val label: String,
    val uid: Int,
    val isSystem: Boolean,
    val icon: Drawable?,
)

/** Enumerates installed apps for the Superuser screen. */
class InstalledAppsProvider(private val context: Context) {

    suspend fun list(): List<AppInfo> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val packages: List<PackageInfo> = runCatching {
            pm.getInstalledPackages(PackageManager.GET_META_DATA)
        }.getOrDefault(emptyList())

        packages.mapNotNull { info ->
            val app = info.applicationInfo ?: return@mapNotNull null
            AppInfo(
                packageName = info.packageName,
                label = runCatching { pm.getApplicationLabel(app).toString() }
                    .getOrDefault(info.packageName),
                uid = app.uid,
                isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                icon = runCatching { pm.getApplicationIcon(app) }.getOrNull(),
            )
        }.sortedBy { it.label.lowercase() }
    }
}
