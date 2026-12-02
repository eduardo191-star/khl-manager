package com.khlsu.manager

import android.app.Application
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.modules.ModuleInstaller
import com.khlsu.manager.core.modules.ModuleRepository
import com.khlsu.manager.core.root.KhleakRootExecutor
import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.settings.SettingsRepository
import com.khlsu.manager.core.superuser.InstalledAppsProvider
import com.khlsu.manager.core.superuser.PolicyRepository
import com.khlsu.manager.domain.usecase.logs.CaptureSystemLogUseCase
import com.khlsu.manager.domain.usecase.logs.ClearAppLogUseCase
import com.khlsu.manager.domain.usecase.logs.ReadAppLogUseCase
import com.khlsu.manager.domain.usecase.modules.ChangeModuleStateUseCase
import com.khlsu.manager.domain.usecase.modules.InstallModuleUseCase
import com.khlsu.manager.domain.usecase.modules.ListModulesUseCase
import com.khlsu.manager.domain.usecase.modules.RunModuleActionUseCase
import com.khlsu.manager.domain.usecase.root.ElevateRootUseCase
import com.khlsu.manager.domain.usecase.root.GetRootStateUseCase
import com.khlsu.manager.domain.usecase.root.ToggleSuUseCase
import com.khlsu.manager.domain.usecase.superuser.ListInstalledAppsUseCase
import com.khlsu.manager.domain.usecase.superuser.LoadSuperuserPolicyUseCase
import com.khlsu.manager.domain.usecase.superuser.SaveSuperuserPolicyUseCase

/**
 * Lightweight service locator. A full DI framework is overkill for this
 * app size; this keeps construction in one place and lets every layer
 * depend on interfaces.
 */
class KhlApp : Application() {

    lateinit var graph: Graph
        private set

    override fun onCreate() {
        super.onCreate()
        graph = Graph(this)
    }

    /** Dependency graph shared by all screens. */
    class Graph(private val app: Application) {

        val appContext: android.content.Context get() = app

        // ---- core services -------------------------------------------------

        val settings: SettingsRepository by lazy { SettingsRepository(app) }

        val log: LogManager by lazy { LogManager(app) }

        val root: RootExecutor by lazy {
            KhleakRootExecutor(app) { settings.current().binaryPathOverride.ifBlank { null } }
        }

        val moduleRepository: ModuleRepository by lazy { ModuleRepository(root) }

        val moduleInstaller: ModuleInstaller by lazy { ModuleInstaller(app, root) }

        val policyRepository: PolicyRepository by lazy { PolicyRepository(root) }

        val appsProvider: InstalledAppsProvider by lazy { InstalledAppsProvider(app) }

        val rootRequests: com.khlsu.manager.core.superuser.RootRequestRepository by lazy {
            com.khlsu.manager.core.superuser.RootRequestRepository(root, policyRepository)
        }

        // ---- domain use cases ----------------------------------------------

        val getRootState: GetRootStateUseCase by lazy { GetRootStateUseCase(root) }
        val elevateRoot: ElevateRootUseCase by lazy { ElevateRootUseCase(root) }
        val toggleSu: ToggleSuUseCase by lazy { ToggleSuUseCase(root) }

        val listModules: ListModulesUseCase by lazy { ListModulesUseCase(moduleRepository) }
        val changeModuleState: ChangeModuleStateUseCase by lazy { ChangeModuleStateUseCase(moduleRepository) }
        val runModuleAction: RunModuleActionUseCase by lazy { RunModuleActionUseCase(moduleRepository) }
        val installModule: InstallModuleUseCase by lazy { InstallModuleUseCase(app, moduleInstaller) }

        val loadPolicy: LoadSuperuserPolicyUseCase by lazy { LoadSuperuserPolicyUseCase(policyRepository) }
        val savePolicy: SaveSuperuserPolicyUseCase by lazy { SaveSuperuserPolicyUseCase(policyRepository) }
        val listApps: ListInstalledAppsUseCase by lazy { ListInstalledAppsUseCase(appsProvider) }

        val readAppLog: ReadAppLogUseCase by lazy { ReadAppLogUseCase(log) }
        val clearAppLog: ClearAppLogUseCase by lazy { ClearAppLogUseCase(log) }
        val captureSystemLog: CaptureSystemLogUseCase by lazy { CaptureSystemLogUseCase() }
    }

    companion object {
        /** Convenience accessor for components without constructor injection. */
        fun graph(app: Application): Graph = (app as KhlApp).graph
    }
}
