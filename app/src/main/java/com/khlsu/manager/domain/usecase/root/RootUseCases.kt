package com.khlsu.manager.domain.usecase.root

import com.khlsu.manager.core.root.KhleakRootExecutor
import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.root.RootState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Reads the live root engine state (daemon, su, version, SELinux). */
class GetRootStateUseCase(private val root: RootExecutor) {

    suspend operator fun invoke(): RootState = withContext(Dispatchers.IO) {
        (root as? KhleakRootExecutor)?.readState()
            ?: RootState(daemonAlive = false, suInstalled = false, binaryVersion = "", selinuxMode = "unknown")
    }
}

/** Runs the full elevation chain (khleak exploit, ~1 minute). */
class ElevateRootUseCase(private val root: RootExecutor) {

    suspend operator fun invoke(onProgress: (String) -> Unit = {}) =
        root.elevate(onProgress)
}

/** Installs or removes the su wrapper exposed to other shells. */
class ToggleSuUseCase(private val root: RootExecutor) {

    suspend operator fun invoke(install: Boolean) =
        if (install) root.installSu() else root.removeSu()
}
