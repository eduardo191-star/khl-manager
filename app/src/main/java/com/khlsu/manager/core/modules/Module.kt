package com.khlsu.manager.core.modules

/**
 * KernelSU-compatible module model. Mirrors what ksud exposes via
 * `ksud module list`: module.prop fields plus the synthetic flag fields.
 */
data class Module(
    val id: String,
    val name: String,
    val version: String,
    val versionCode: Long,
    val author: String,
    val description: String,
    val enabled: Boolean,
    val update: Boolean,
    val remove: Boolean,
    val hasWebUi: Boolean,
    val hasAction: Boolean,
    val mountNeeded: Boolean,
) {
    val stateLabelPriority: Int
        get() = when {
            remove -> 3
            !enabled -> 2
            update -> 1
            else -> 0
        }
}
