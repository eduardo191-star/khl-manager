package com.khlsu.manager.core.modules

/**
 * Flag/entry file names, identical to KernelSU's ksud defs so modules built
 * for KernelSU/Magisk behave exactly the same here.
 */
object ModuleFlags {
    const val PROP_FILE: String = "module.prop"
    const val DISABLE_FILE: String = "disable"
    const val UPDATE_FILE: String = "update"
    const val REMOVE_FILE: String = "remove"
    const val SKIP_MOUNT_FILE: String = "skip_mount"
    const val WEBROOT_DIR: String = "webroot"
    const val ACTION_SCRIPT: String = "action.sh"
    const val UNINSTALL_SCRIPT: String = "uninstall.sh"
    const val CUSTOMIZE_SCRIPT: String = "customize.sh"
    const val SYSTEM_DIR: String = "system"
    const val SYSTEM_PROP: String = "system.prop"
    const val SEPOLICY_RULE: String = "sepolicy.rule"

    /** ksud validates module ids with ^[a-zA-Z][a-zA-Z0-9._-]+$. */
    const val ID_REGEX: String = "^[a-zA-Z][a-zA-Z0-9._-]+$"
}
