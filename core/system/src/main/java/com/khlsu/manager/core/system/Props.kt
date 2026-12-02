package com.khlsu.manager.core.system

import android.os.Build

/**
 * Shared system property reader. Every screen that needs device facts
 * (status card, module installer environment, logs) goes through here.
 */
object Props {

    /**
     * android.os.SystemProperties is hidden API (absent from the SDK
     * stubs), so it is reached through reflection; every device property
     * read in the app funnels through this single accessor.
     */
    private val sysPropGet: java.lang.reflect.Method? = runCatching {
        Class.forName("android.os.SystemProperties")
            .getMethod("get", String::class.java, String::class.java)
    }.getOrNull()

    fun get(name: String, fallback: String = ""): String =
        runCatching {
            sysPropGet?.invoke(null, name, fallback) as? String ?: fallback
        }.getOrElse { fallback }

    val sdkInt: Int get() = Build.VERSION.SDK_INT
    val release: String get() = Build.VERSION.RELEASE ?: ""

    val selinuxEnforcing: Boolean
        get() = get("ro.boot.selinux", "enforcing") == "enforcing" &&
            get("selinux.reload_policy", "0") != "1"

    fun selinuxMode(): String {
        val enforcing = get("ro.boot.selinux", "enforcing") == "enforcing"
        return if (enforcing) "enforcing" else "permissive"
    }
}
