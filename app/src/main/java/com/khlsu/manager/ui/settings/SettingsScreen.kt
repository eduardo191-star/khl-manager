package com.khlsu.manager.ui.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.FilterChip
import androidx.compose.material3.ListItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.khlsu.manager.BuildConfig
import com.khlsu.manager.R
import com.khlsu.manager.core.settings.ThemeMode
import com.khlsu.manager.ui.VmFactory
import com.khlsu.manager.ui.components.SectionHeader

/** Settings: theme selects, boot behaviour, binary path, about. */
@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel = viewModel(
        factory = VmFactory.create { graph -> SettingsViewModel(graph) },
    ),
) {
    val settings by viewModel.settings.collectAsState()
    var binaryPath by remember(settings.binaryPathOverride) {
        mutableStateOf(settings.binaryPathOverride)
    }

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        SectionHeader(title = stringResource(R.string.settings_section_appearance))

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ThemeMode.entries.forEach { mode ->
                FilterChip(
                    selected = settings.themeMode == mode,
                    onClick = { viewModel.setThemeMode(mode) },
                    label = {
                        Text(
                            stringResource(
                                when (mode) {
                                    ThemeMode.SYSTEM -> R.string.settings_theme_system
                                    ThemeMode.LIGHT -> R.string.settings_theme_light
                                    ThemeMode.DARK -> R.string.settings_theme_dark
                                },
                            ),
                        )
                    },
                )
            }
        }

        ListItem(
            headlineContent = { Text(stringResource(R.string.settings_dynamic_color)) },
            supportingContent = { Text(stringResource(R.string.settings_dynamic_color_summary)) },
            trailingContent = {
                Switch(
                    checked = settings.dynamicColor,
                    onCheckedChange = viewModel::setDynamicColor,
                )
            },
        )

        SectionHeader(title = stringResource(R.string.settings_section_root))

        ListItem(
            headlineContent = { Text(stringResource(R.string.settings_auto_elevate)) },
            supportingContent = { Text(stringResource(R.string.settings_auto_elevate_summary)) },
            trailingContent = {
                Switch(
                    checked = settings.autoElevate,
                    onCheckedChange = viewModel::setAutoElevate,
                )
            },
        )
        ListItem(
            headlineContent = { Text(stringResource(R.string.settings_su_on_boot)) },
            supportingContent = { Text(stringResource(R.string.settings_su_on_boot_summary)) },
            trailingContent = {
                Switch(
                    checked = settings.installSuOnBoot,
                    onCheckedChange = viewModel::setInstallSuOnBoot,
                )
            },
        )

        OutlinedTextField(
            value = binaryPath,
            onValueChange = { binaryPath = it },
            label = { Text(stringResource(R.string.settings_binary_path)) },
            supportingText = { Text(stringResource(R.string.settings_binary_path_summary)) },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
        )
        Row {
            androidx.compose.material3.TextButton(
                onClick = { viewModel.setBinaryPath(binaryPath) },
            ) { Text(stringResource(R.string.ok)) }
        }

        SectionHeader(title = stringResource(R.string.settings_section_policy))
        ListItem(
            headlineContent = { Text(stringResource(R.string.settings_notifications)) },
            supportingContent = { Text(stringResource(R.string.settings_notifications_summary)) },
            trailingContent = {
                Switch(
                    checked = settings.requestNotifications,
                    onCheckedChange = viewModel::setRequestNotifications,
                )
            },
        )

        SectionHeader(title = stringResource(R.string.settings_section_about))
        Text(
            stringResource(R.string.settings_about_summary, BuildConfig.VERSION_NAME),
            style = androidx.compose.material3.MaterialTheme.typography.bodyMedium,
            color = androidx.compose.material3.MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
