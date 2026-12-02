package com.khlsu.manager.ui.superuser

import androidx.compose.foundation.Image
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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.khlsu.manager.R
import com.khlsu.manager.ui.VmFactory
import com.khlsu.manager.ui.components.DrawableImage
import com.khlsu.manager.ui.components.EmptyState
import com.khlsu.manager.ui.components.SectionHeader

/**
 * App authorization screen: allow/deny root per app, KernelSU-manager style,
 * plus a banner for pending interactive root requests.
 */
@Composable
fun SuperuserScreen(
    viewModel: SuperuserViewModel = viewModel(
        factory = VmFactory.create { graph -> SuperuserViewModel(graph) },
    ),
) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        SectionHeader(
            title = stringResource(R.string.superuser_title),
            subtitle = stringResource(
                R.string.superuser_default_mode_summary,
            ) + ": " + state.policy.defaultPolicy,
        )

        if (state.pendingRequests.isNotEmpty()) {
            Card(
                Modifier
                    .fillMaxWidth()
                    .padding(top = 8.dp),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.errorContainer,
                ),
            ) {
                Row(
                    Modifier.padding(12.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        stringResource(
                            R.string.superuser_pending_banner,
                            state.pendingRequests.size,
                        ),
                        modifier = Modifier.weight(1f),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    TextButton(onClick = {
                        context.startActivity(
                            com.khlsu.manager.ui.superuser.RootRequestActivity.intent(
                                context,
                                state.pendingRequests.first().cookie,
                            ),
                        )
                    }) {
                        Text(stringResource(R.string.superuser_pending_review))
                    }
                }
            }
        }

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
                            app.icon?.let { drawable ->
                                Image(
                                    bitmap = DrawableImage.toImageBitmap(drawable),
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
