package com.khlsu.manager.ui.navigation

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import com.khlsu.manager.ui.logs.LogsScreen
import com.khlsu.manager.ui.modules.ModulesScreen
import com.khlsu.manager.ui.settings.SettingsScreen
import com.khlsu.manager.ui.status.StatusScreen
import com.khlsu.manager.ui.superuser.SuperuserScreen

private fun iconFor(screen: Screen): ImageVector = when (screen) {
    Screen.STATUS -> Icons.Filled.Dns
    Screen.SUPERUSER -> Icons.Filled.Security
    Screen.MODULES -> Icons.Filled.Extension
    Screen.LOGS -> Icons.Filled.Description
    Screen.SETTINGS -> Icons.Filled.Settings
}

/** Bottom navigation bar shared by all top-level screens. */
@Composable
fun KhlBottomBar(navController: NavHostController) {
    val backStack by navController.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route
    NavigationBar {
        Screen.entries.forEach { screen ->
            NavigationBarItem(
                selected = currentRoute == screen.route,
                onClick = {
                    navController.navigate(screen.route) {
                        popUpTo(navController.graph.startDestinationId) { saveState = true }
                        launchSingleTop = true
                        restoreState = true
                    }
                },
                icon = { Icon(iconFor(screen), contentDescription = null) },
                label = { Text(stringResource(screen.labelRes)) },
            )
        }
    }
}

/** App navigation graph: one composable per top-level screen. */
@Composable
fun KhlNavHost(navController: NavHostController, modifier: Modifier = Modifier) {
    NavHost(
        navController = navController,
        startDestination = Screen.STATUS.route,
        modifier = modifier,
    ) {
        composable(Screen.STATUS.route) { StatusScreen() }
        composable(Screen.SUPERUSER.route) { SuperuserScreen() }
        composable(Screen.MODULES.route) { ModulesScreen() }
        composable(Screen.LOGS.route) { LogsScreen() }
        composable(Screen.SETTINGS.route) { SettingsScreen() }
    }
}

/** Standard scaffold wiring top bar + bottom bar + nav host together. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KhlScaffold(navController: NavHostController) {
    val backStack by navController.currentBackStackEntryAsState()
    val currentRoute = backStack?.destination?.route
    val screen = Screen.entries.firstOrNull { it.route == currentRoute } ?: Screen.STATUS

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(screen.labelRes)) },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
        bottomBar = { KhlBottomBar(navController) },
    ) { padding ->
        KhlNavHost(navController, Modifier.padding(padding))
    }
}
