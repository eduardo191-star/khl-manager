package com.khlsu.manager.core.system

import android.os.Build

/** Static device facts shown on the Status screen. */
data class SystemInfo(
    val model: String,
    val device: String,
    val androidVersion: String,
    val sdk: Int,
    val kernel: String,
    val selinux: String,
) {
    companion object {
        fun collect(selinuxMode: String): SystemInfo = SystemInfo(
            model = Build.MODEL ?: "",
            device = Build.DEVICE ?: "",
            androidVersion = Props.release,
            sdk = Props.sdkInt,
            kernel = runCatching { System.getProperty("os.version") ?: "" }.getOrElse { "" },
            selinux = selinuxMode,
        )
    }
}
