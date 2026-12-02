package com.khlsu.manager.ui.logs

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.khlsu.manager.R
import com.khlsu.manager.ui.VmFactory
import com.khlsu.manager.ui.components.EmptyState

/** Logs screen: app operations log and filtered system logcat. */
@Composable
fun LogsScreen(
    viewModel: LogsViewModel = viewModel(
        factory = VmFactory.create { graph -> LogsViewModel(graph) },
    ),
) {
    val state by viewModel.state.collectAsState()
    val tab = remember { mutableIntStateOf(0) }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = tab.intValue == 0,
                onClick = { tab.intValue = 0 },
                label = { Text(stringResource(R.string.logs_tab_app)) },
            )
            FilterChip(
                selected = tab.intValue == 1,
                onClick = { tab.intValue = 1 },
                label = { Text(stringResource(R.string.logs_tab_system)) },
            )
            OutlinedButton(onClick = viewModel::refresh, enabled = !state.busy) {
                Text(stringResource(R.string.logs_refresh))
            }
            OutlinedButton(onClick = viewModel::clearAppLog) {
                Text(stringResource(R.string.logs_clear))
            }
        }

        val content = if (tab.intValue == 0) state.appLog else state.systemLog
        if (content.isBlank()) {
            EmptyState(Icons.Filled.BugReport, stringResource(R.string.logs_empty))
        } else {
            Text(
                text = content,
                fontFamily = FontFamily.Monospace,
                style = androidx.compose.material3.MaterialTheme.typography.labelSmall,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(top = 8.dp)
                    .verticalScroll(rememberScrollState())
                    .horizontalScroll(rememberScrollState()),
            )
        }
    }
}
