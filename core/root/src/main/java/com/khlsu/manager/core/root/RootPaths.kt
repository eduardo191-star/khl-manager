package com.khlsu.manager.core.root

import android.content.Context
import java.io.File

/**
 * Resolves the paths of everything the root engine needs. Single source of
 * truth so the executor, the module installer and the settings screen all
 * agree on where the binary and its runtime files live.
 */
object RootPaths {

    /** Name of the bundled binary inside the APK (jniLibs). */
    const val LIB_NAME: String = "libkhl.so"

    /** Default install location of the su wrapper produced by `su-install`. */
    const val SU_WRAPPER_PATH: String = "/data/local/tmp/su"

    /** Directory where the superuser policy is persisted (root-owned). */
    const val POLICY_DIR: String = "/data/adb/khlsu"
    const val POLICY_FILE: String = "$POLICY_DIR/policy.json"

    /**
     * Flat policy the rootd daemon reads directly (one rule per line:
     * "<uid> <allow|deny> <until_epoch_ms>"). Written in sync with
     * [POLICY_FILE]; see docs/API.md.
     */
    const val POLICY_FLAT_FILE: String = "$POLICY_DIR/policy.vmap"

    /** Pending interactive root requests (daemon ↔ manager contract). */
    const val REQUESTS_DIR: String = "$POLICY_DIR/requests"

    /** How long rootd waits for the manager's answer (seconds). */
    const val REQUEST_TIMEOUT_SECONDS: Int = 60

    /** KernelSU-compatible module roots (same layout as ksud). */
    const val MODULES_DIR: String = "/data/adb/modules"
    const val MODULES_UPDATE_DIR: String = "/data/adb/modules_update"

    /** Boot engine script (assets/modules-boot.sh) installed for rootd/boot. */
    const val MODULES_BOOT_SCRIPT: String = "$POLICY_DIR/modules-boot.sh"

    /** Staging area readable/writable by both the app (via root copy) and root. */
    const val STAGING_DIR: String = "/data/local/tmp/khlsu"

    /** Default fallback path when the user overrides the binary location. */
    const val FALLBACK_BINARY_PATH: String = "/data/local/tmp/khleak-fix"

    /** Path of the bundled binary inside nativeLibraryDir. */
    fun bundledBinary(context: Context): File =
        File(context.applicationInfo.nativeLibraryDir, LIB_NAME)

    /** Effective binary path, honouring a user override. */
    fun effectiveBinary(context: Context, override: String?): File {
        if (!override.isNullOrBlank()) {
            val custom = File(override)
            if (custom.canExecute()) return custom
        }
        val bundled = bundledBinary(context)
        if (bundled.canExecute()) return bundled
        return File(FALLBACK_BINARY_PATH)
    }
}
