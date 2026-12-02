package com.khlsu.manager.ui.logs

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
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
    val listState = rememberLazyListState()

    Column(Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = tab.intValue) {
            Tab(
                selected = tab.intValue == 0,
                onClick = { tab.intValue = 0 },
                text = { Text(stringResource(R.string.logs_tab_app)) },
            )
            Tab(
                selected = tab.intValue == 1,
                onClick = { tab.intValue = 1 },
                text = { Text(stringResource(R.string.logs_tab_system)) },
            )
        }

        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp),
            horizontalArrangement = Arrangement.End,
        ) {
            IconButton(onClick = viewModel::refresh, enabled = !state.busy) {
                Icon(Icons.Filled.Refresh, contentDescription = stringResource(R.string.logs_refresh))
            }
            IconButton(
                onClick = viewModel::clearAppLog,
                enabled = tab.intValue == 0 && state.appLog.isNotBlank(),
            ) {
                Icon(Icons.Filled.Delete, contentDescription = stringResource(R.string.logs_clear))
            }
        }

        val content = if (tab.intValue == 0) state.appLog else state.systemLog
        val lines = remember(content) { content.lines().filter { it.isNotBlank() } }

        if (lines.isEmpty()) {
            EmptyState(Icons.Filled.BugReport, stringResource(R.string.logs_empty))
        } else {
            LazyColumn(
                state = listState,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 12.dp),
            ) {
                items(lines.size) { i ->
                    Text(
                        text = lines[i],
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        modifier = Modifier.padding(vertical = 1.dp),
                    )
                }
            }
        }
    }
}
