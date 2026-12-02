package com.khlsu.manager.ui.modules

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Extension
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.khlsu.manager.R
import com.khlsu.manager.core.modules.Module
import com.khlsu.manager.ui.VmFactory
import com.khlsu.manager.ui.components.ConfirmDialog
import com.khlsu.manager.ui.components.EmptyState
import com.khlsu.manager.ui.components.SectionHeader

/**
 * Module manager: install button (SAF zip picker), installed module list
 * with per-module enable switch and an overflow menu (run action, WebUI,
 * update, uninstall).
 */
@Composable
fun ModulesScreen(
    viewModel: ModulesViewModel = viewModel(
        factory = VmFactory.create { graph -> ModulesViewModel(graph) },
    ),
) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current

    // Install picker (green button) and update picker (per-module menu).
    val installPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri -> uri?.let { viewModel.installFromUri(it) } }

    val updatePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        val target = state.pendingUpdateId
        if (uri != null && target != null) {
            viewModel.installFromUri(uri, updateModuleId = target)
        } else if (uri != null) {
            viewModel.installFromUri(uri)
        }
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        SectionHeader(
            title = stringResource(R.string.modules_title),
            subtitle = stringResource(R.string.modules_install),
        )

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    installPicker.launch(arrayOf("application/zip", "application/octet-stream"))
                },
                enabled = !state.busy,
            ) {
                Text(stringResource(R.string.modules_install))
            }
        }

        state.message?.let { message ->
            Card(Modifier.fillMaxWidth().padding(top = 8.dp)) {
                Column(Modifier.padding(12.dp)) {
                    Text(
                        message,
                        style = MaterialTheme.typography.bodyMedium,
                        fontFamily = FontFamily.Monospace,
                    )
                    TextButton(onClick = viewModel::clearMessage) {
                        Text(stringResource(R.string.close))
                    }
                }
            }
        }

        if (state.modules.isEmpty() && !state.busy) {
            EmptyState(Icons.Filled.Extension, stringResource(R.string.modules_empty))
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(top = 8.dp),
            ) {
                items(state.modules, key = { it.id }) { module ->
                    ModuleCard(
                        module = module,
                        onToggle = { viewModel.setEnabled(module, !module.enabled) },
                        onRunAction = { viewModel.runAction(module) },
                        onWebUi = { WebUiActivity.start(context, module.id) },
                        onUpdate = {
                            viewModel.beginUpdate(module)
                            updatePicker.launch(
                                arrayOf("application/zip", "application/octet-stream"),
                            )
                        },
                        onUninstall = { viewModel.beginUninstall(module) },
                    )
                }
            }
        }
    }

    // Uninstall confirmation (Magisk-style: applies on next boot).
    val pendingId = state.pendingUninstallId
    if (pendingId != null) {
        val module = state.modules.firstOrNull { it.id == pendingId }
        ConfirmDialog(
            title = stringResource(R.string.modules_uninstall_confirm_title),
            body = stringResource(
                R.string.modules_uninstall_confirm_body,
                module?.name ?: pendingId,
            ),
            onConfirm = viewModel::confirmUninstall,
            onDismiss = viewModel::cancelPending,
        )
    }
}

@Composable
private fun ModuleCard(
    module: Module,
    onToggle: () -> Unit,
    onRunAction: () -> Unit,
    onWebUi: () -> Unit,
    onUpdate: () -> Unit,
    onUninstall: () -> Unit,
) {
    var menuOpen by remember { mutableStateOf(false) }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text(module.name, style = MaterialTheme.typography.titleMedium)
                    Text(
                        stringResource(R.string.modules_by_author, module.author) +
                            " · " + stringResource(
                                R.string.modules_version,
                                module.version,
                                module.versionCode,
                            ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(checked = module.enabled, onCheckedChange = { onToggle() })
                IconButton(onClick = { menuOpen = true }) {
                    Icon(Icons.Filled.MoreVert, contentDescription = null)
                }
                DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                    if (module.hasAction) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.modules_menu_action)) },
                            onClick = { menuOpen = false; onRunAction() },
                        )
                    }
                    if (module.hasWebUi) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.modules_menu_webui)) },
                            onClick = { menuOpen = false; onWebUi() },
                        )
                    }
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.modules_menu_update)) },
                        onClick = { menuOpen = false; onUpdate() },
                    )
                    DropdownMenuItem(
                        text = { Text(stringResource(R.string.modules_menu_uninstall)) },
                        onClick = { menuOpen = false; onUninstall() },
                    )
                }
            }

            if (module.description.isNotBlank()) {
                Text(
                    module.description,
                    style = MaterialTheme.typography.bodyMedium,
                    maxLines = 3,
                )
            }
            Text(
                stateLabel(module),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
            )
        }
    }
}

@Composable
private fun stateLabel(module: Module): String = when {
    module.remove -> stringResource(R.string.modules_state_remove)
    !module.enabled -> stringResource(R.string.modules_state_disabled)
    module.update -> stringResource(R.string.modules_state_update)
    else -> stringResource(R.string.modules_state_enabled)
}
