package com.khlsu.manager

import android.app.Application
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.root.KhleakRootExecutor
import com.khlsu.manager.core.root.RootExecutor
import com.khlsu.manager.core.settings.SettingsRepository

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

        val settings: SettingsRepository by lazy { SettingsRepository(app) }

        val log: LogManager by lazy { LogManager(app) }

        val root: RootExecutor by lazy {
            KhleakRootExecutor(app) { settings.current().binaryPathOverride.ifBlank { null } }
        }
    }

    companion object {
        /** Convenience accessor for components without constructor injection. */
        fun graph(app: Application): Graph = (app as KhlApp).graph
    }
}
