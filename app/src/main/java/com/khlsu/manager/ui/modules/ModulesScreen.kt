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
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.khlsu.manager.R
import com.khlsu.manager.core.modules.Module
import com.khlsu.manager.ui.VmFactory
import com.khlsu.manager.ui.components.EmptyState
import com.khlsu.manager.ui.components.SectionHeader

/** Module manager screen: list, toggle, install zips, open WebUIs. */
@Composable
fun ModulesScreen(
    viewModel: ModulesViewModel = viewModel(
        factory = VmFactory.create { graph -> ModulesViewModel(graph) },
    ),
) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current

    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        uri?.let(viewModel::installFromUri)
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        SectionHeader(
            title = stringResource(R.string.modules_title),
            subtitle = stringResource(R.string.modules_install),
        )

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(
                onClick = {
                    picker.launch(arrayOf("application/zip", "application/octet-stream"))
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
                        fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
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
                        onRemove = { viewModel.markRemove(module, !module.remove) },
                        onAction = { viewModel.runAction(module) },
                        onWebUi = {
                            WebUiActivity.start(context, module.id)
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun ModuleCard(
    module: Module,
    onToggle: () -> Unit,
    onRemove: () -> Unit,
    onAction: () -> Unit,
    onWebUi: () -> Unit,
) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(module.name, style = MaterialTheme.typography.titleMedium)
            Text(
                stringResource(R.string.modules_by_author, module.author) +
                    " · " + stringResource(R.string.modules_version, module.version, module.versionCode),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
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
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = onToggle) {
                    Text(
                        stringResource(
                            if (module.enabled) R.string.modules_disable else R.string.modules_enable,
                        ),
                    )
                }
                TextButton(onClick = onRemove) {
                    Text(
                        stringResource(
                            if (module.remove) R.string.modules_undo_uninstall else R.string.modules_uninstall,
                        ),
                    )
                }
                if (module.hasAction) {
                    TextButton(onClick = onAction) {
                        Text(stringResource(R.string.modules_action))
                    }
                }
                if (module.hasWebUi) {
                    AssistChip(onClick = onWebUi, label = {
                        Text(stringResource(R.string.modules_webui))
                    })
                }
            }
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
