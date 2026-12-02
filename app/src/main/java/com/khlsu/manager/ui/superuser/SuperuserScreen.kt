package com.khlsu.manager.ui.superuser

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.khlsu.manager.R
import com.khlsu.manager.ui.VmFactory
import com.khlsu.manager.ui.components.EmptyState
import com.khlsu.manager.ui.components.SectionHeader

/**
 * App authorization screen: allow/deny root per app, KernelSU-manager style.
 */
@Composable
fun SuperuserScreen(
    viewModel: SuperuserViewModel = viewModel(
        factory = VmFactory.create { graph -> SuperuserViewModel(graph) },
    ),
) {
    val state by viewModel.state.collectAsState()

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        SectionHeader(
            title = stringResource(R.string.superuser_title),
            subtitle = stringResource(
                R.string.superuser_default_mode_summary,
            ) + ": " + state.policy.defaultPolicy,
        )

        OutlinedTextField(
            value = state.query,
            onValueChange = viewModel::setQuery,
            label = { Text(stringResource(R.string.superuser_search_hint)) },
            modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            singleLine = true,
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = state.showOnlyAllowed,
                onClick = { viewModel.setShowOnlyAllowed(!state.showOnlyAllowed) },
                label = { Text(stringResource(R.string.superuser_allowed_section)) },
            )
            FilterChip(
                selected = state.policy.defaultPolicy == "allow",
                onClick = {
                    viewModel.setDefaultPolicy(state.policy.defaultPolicy != "allow")
                },
                label = { Text(stringResource(R.string.superuser_default_mode_title)) },
            )
        }

        if (state.filteredApps.isEmpty()) {
            EmptyState(Icons.Filled.Apps, stringResource(R.string.superuser_empty))
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                items(state.filteredApps, key = { it.packageName }) { app ->
                    val allowed = app.packageName in state.allowedPackages
                    ListItem(
                        headlineContent = { Text(app.label) },
                        supportingContent = {
                            Text(
                                app.packageName + " · " +
                                    stringResource(R.string.superuser_uid_label, app.uid),
                            )
                        },
                        leadingContent = {
                            app.icon?.let {
                                Icon(
                                    it,
                                    contentDescription = null,
                                    modifier = Modifier.size(40.dp),
                                )
                            }
                        },
                        trailingContent = {
                            Switch(
                                checked = allowed,
                                onCheckedChange = { checked ->
                                    if (checked) {
                                        viewModel.setDecision(app, allow = true)
                                    } else {
                                        viewModel.setDecision(app, allow = false)
                                    }
                                },
                            )
                        },
                    )
                }
            }
        }

        state.message?.let {
            Text(
                it,
                color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
    }
}
