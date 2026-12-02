package com.khlsu.manager.core.root

/** Snapshot of the root engine state shown on the Status screen. */
data class RootState(
    val daemonAlive: Boolean,
    val suInstalled: Boolean,
    val binaryVersion: String,
    val selinuxMode: String,
) {
    val healthy: Boolean get() = daemonAlive
}
