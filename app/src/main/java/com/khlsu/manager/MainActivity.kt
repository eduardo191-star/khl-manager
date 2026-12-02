package com.khlsu.manager

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import com.khlsu.manager.core.settings.ThemeMode
import com.khlsu.manager.ui.navigation.KhlScaffold
import com.khlsu.manager.ui.theme.KhlTheme

/**
 * Single-activity Compose host. All top-level screens live in the nav graph
 * (Status / Superuser / Modules / Logs / Settings).
 */
class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val graph = (application as KhlApp).graph
        setContent {
            val settings by graph.settings.settings.collectAsState()
            KhlTheme(settings = settings) {
                KhlScaffold(navController = androidx.navigation.compose.rememberNavController())
            }
        }
    }
}
