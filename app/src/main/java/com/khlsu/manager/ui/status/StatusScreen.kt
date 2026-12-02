package com.khlsu.manager.ui.status

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.khlsu.manager.KhlApp
import com.khlsu.manager.R
import com.khlsu.manager.ui.components.SectionHeader
import com.khlsu.manager.ui.components.StatusCard
import com.khlsu.manager.ui.components.StatusCardRow
import com.khlsu.manager.ui.theme.KhlError
import com.khlsu.manager.ui.theme.KhlOk

/** Dashboard: root state, device facts and the elevation actions. */
@Composable
fun StatusScreen(
    viewModel: StatusViewModel = viewModel(
        factory = com.khlsu.manager.ui.VmFactory.create { graph -> StatusViewModel(graph) },
    ),
) {
    val state by viewModel.state.collectAsState()

    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        SectionHeader(
            title = stringResource(R.string.status_title),
            subtitle = if (state.root.healthy) {
                stringResource(R.string.status_root_active)
            } else {
                stringResource(R.string.status_root_inactive)
            },
        )

        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Button(
                onClick = viewModel::activateRoot,
                enabled = !state.busy,
                modifier = Modifier.weight(1f),
            ) {
                Text(stringResource(R.string.status_activate))
            }
            OutlinedButton(
                onClick = viewModel::refresh,
                enabled = !state.busy,
            ) {
                Text(stringResource(R.string.logs_refresh))
            }
        }

        if (state.busy) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                CircularProgressIndicator(Modifier.padding(4.dp))
                Text(stringResource(R.string.status_elevating))
            }
        }

        state.message?.let {
            Text(it, color = KhlError, style = MaterialTheme.typography.bodyMedium)
        }

        StatusCardRow(
            left = {
                StatusCard(
                    title = stringResource(R.string.status_card_daemon),
                    value = if (state.root.daemonAlive) {
                        stringResource(R.string.status_value_yes)
                    } else {
                        stringResource(R.string.status_value_no)
                    },
                    valueColor = if (state.root.daemonAlive) KhlOk else KhlError,
                )
            },
            right = {
                StatusCard(
                    title = stringResource(R.string.status_card_selinux),
                    value = state.root.selinuxMode,
                    valueColor = if (state.root.selinuxMode == "permissive") KhlOk else KhlError,
                )
            },
        )
        StatusCardRow(
            left = {
                StatusCard(
                    title = stringResource(R.string.status_card_version),
                    value = state.root.binaryVersion.ifBlank {
                        stringResource(R.string.status_value_unknown)
                    },
                    monospaceValue = true,
                )
            },
            right = {
                StatusCard(
                    title = stringResource(R.string.status_card_device),
                    value = state.system?.model ?: stringResource(R.string.status_value_unknown),
                )
            },
        )
        StatusCard(
            title = stringResource(R.string.status_card_kernel),
            value = state.system?.kernel ?: stringResource(R.string.status_value_unknown),
            monospaceValue = true,
        )

        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(
                onClick = { viewModel.toggleSu(true) },
                enabled = !state.busy && state.root.healthy && !state.root.suInstalled,
            ) {
                Text(stringResource(R.string.status_install_su))
            }
            OutlinedButton(
                onClick = { viewModel.toggleSu(false) },
                enabled = !state.busy && state.root.healthy && state.root.suInstalled,
            ) {
                Text(stringResource(R.string.status_remove_su))
            }
        }
    }
}
