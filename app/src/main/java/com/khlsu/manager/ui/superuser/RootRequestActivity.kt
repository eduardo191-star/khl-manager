package com.khlsu.manager.ui.superuser

import android.content.Context
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import com.khlsu.manager.KhlApp
import com.khlsu.manager.R
import com.khlsu.manager.core.log.LogManager
import com.khlsu.manager.core.superuser.GrantScope
import com.khlsu.manager.core.superuser.RootRequest
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Magisk-style superuser prompt. Shown from the root-request notification
 * (or the Superuser screen's pending banner). The daemon is blocked waiting
 * for <cookie>.rsp; the countdown auto-denies when it expires.
 */
class RootRequestActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val cookie = intent.getStringExtra(EXTRA_COOKIE)

        setContent {
            com.khlsu.manager.ui.theme.KhlTheme(
                settings = KhlApp.graph(application).settings.current(),
            ) {
                RequestDialog(cookie)
            }
        }
    }

    @Composable
    private fun RequestDialog(cookie: String?) {
        val graph = KhlApp.graph(application)
        var request by remember { mutableStateOf<RootRequest?>(null) }
        var missing by remember { mutableStateOf(false) }
        var scope by remember { mutableStateOf(GrantScope.ONCE) }
        var secondsLeft by remember {
            mutableIntStateOf(com.khlsu.manager.core.root.RootPaths.REQUEST_TIMEOUT_SECONDS)
        }
        var busy by remember { mutableStateOf(false) }

        LaunchedEffect(cookie) {
            val found = graph.rootRequests.list().firstOrNull {
                cookie == null || it.cookie == cookie
            }
            if (found == null) missing = true else request = found
        }

        // Auto-deny countdown, mirrors rootd's own timeout.
        LaunchedEffect(request) {
            if (request == null) return@LaunchedEffect
            while (secondsLeft > 0) {
                delay(1_000)
                secondsLeft--
            }
            if (!busy) {
                busy = true
                decide(request!!, allow = false, scope = GrantScope.ONCE)
            }
        }

        androidx.compose.material3.Surface(
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.0f),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                Modifier.fillMaxWidth().padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.surface,
                    ),
                    elevation = CardDefaults.cardElevation(defaultElevation = 8.dp),
                ) {
                    Column(
                        Modifier.fillMaxWidth().padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        val req = request
                        if (missing || req == null) {
                            Text(
                                stringResource(R.string.request_none_pending),
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Row(
                                Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End,
                            ) {
                                OutlinedButton(onClick = { finish() }) {
                                    Text(stringResource(R.string.close))
                                }
                            }
                            return@Column
                        }

                        Text(
                            stringResource(R.string.request_title),
                            style = MaterialTheme.typography.titleLarge,
                        )
                        AppIdentity(req)
                        Text(
                            stringResource(
                                R.string.request_subtitle,
                                appLabel(req.packageName),
                            ),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Text(
                            stringResource(R.string.request_uid_label, req.uid, req.pid),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        SectionLabel(stringResource(R.string.request_command_label))
                        Text(
                            req.command.ifBlank { "(shell)" },
                            style = MaterialTheme.typography.bodyMedium,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            ScopeChip(
                                selected = scope == GrantScope.ONCE,
                                label = stringResource(R.string.request_scope_once),
                            ) { scope = GrantScope.ONCE }
                            ScopeChip(
                                selected = scope == GrantScope.MINUTES_10,
                                label = stringResource(R.string.request_scope_minutes),
                            ) { scope = GrantScope.MINUTES_10 }
                            ScopeChip(
                                selected = scope == GrantScope.FOREVER,
                                label = stringResource(R.string.request_scope_forever),
                            ) { scope = GrantScope.FOREVER }
                        }

                        LinearProgressIndicator(
                            progress = { secondsLeft.toFloat() / timeoutSeconds() },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Text(
                            stringResource(R.string.request_expires_in, secondsLeft),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        Row(
                            Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End),
                        ) {
                            OutlinedButton(
                                onClick = {
                                    busy = true
                                    decide(req, allow = false, scope = GrantScope.ONCE)
                                },
                                enabled = !busy,
                            ) {
                                Text(stringResource(R.string.request_deny))
                            }
                            Button(
                                onClick = {
                                    busy = true
                                    decide(req, allow = true, scope = scope)
                                },
                                enabled = !busy,
                            ) {
                                Text(stringResource(R.string.request_allow))
                            }
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun AppIdentity(request: RootRequest) {
        val icon = runCatching {
            packageManager.getApplicationIcon(request.packageName)
        }.getOrNull()
        if (icon != null) {
            Image(
                bitmap = com.khlsu.manager.ui.components.DrawableImage.toImageBitmap(icon),
                contentDescription = null,
                modifier = Modifier.size(56.dp),
            )
        }
    }

    private fun appLabel(packageName: String): String = runCatching {
        packageManager.getApplicationLabel(
            packageManager.getApplicationInfo(packageName, 0),
        ).toString()
    }.getOrDefault(packageName)

    private fun timeoutSeconds(): Float =
        com.khlsu.manager.core.root.RootPaths.REQUEST_TIMEOUT_SECONDS.toFloat()

    private fun decide(request: RootRequest, allow: Boolean, scope: GrantScope) {
        val graph = KhlApp.graph(application)
        lifecycleScope.launch {
            val result = graph.rootRequests.respond(request, allow, scope)
            graph.log.append(
                LogManager.TAG_SUPERUSER,
                "request ${request.cookie} uid=${request.uid} -> " +
                    (if (allow) "allow" else "deny") + " scope=$scope rc=${result.code}",
            )
            // Next pending request, if any.
            val next = graph.rootRequests.list().firstOrNull()
            val intent = next?.let { RootRequestActivity.intent(this@RootRequestActivity, it.cookie) }
            if (intent != null) {
                startActivity(intent)
            }
            finish()
        }
    }

    companion object {
        const val EXTRA_COOKIE: String = "cookie"

        fun intent(context: Context, cookie: String?): Intent =
            Intent(context, RootRequestActivity::class.java).apply {
                putExtra(EXTRA_COOKIE, cookie)
            }
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

@Composable
private fun ScopeChip(selected: Boolean, label: String, onClick: () -> Unit) {
    FilterChip(selected = selected, onClick = onClick, label = { Text(label) })
}
