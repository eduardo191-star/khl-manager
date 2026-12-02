package com.khlsu.manager.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import com.khlsu.manager.core.settings.Settings
import com.khlsu.manager.core.settings.ThemeMode

private val LightColors = lightColorScheme(
    primary = KhlPrimary,
    onPrimary = KhlOnPrimary,
    primaryContainer = KhlPrimaryContainer,
    onPrimaryContainer = KhlOnPrimaryContainer,
    secondary = KhlSecondary,
    onSecondary = KhlOnSecondary,
    secondaryContainer = KhlSecondaryContainer,
    onSecondaryContainer = KhlOnSecondaryContainer,
    surface = KhlSurface,
    onSurface = KhlOnSurface,
    surfaceVariant = KhlSurfaceVariant,
    onSurfaceVariant = KhlOnSurfaceVariant,
    outline = KhlOutline,
    error = KhlError,
)

private val DarkColors = darkColorScheme(
    primary = KhlPrimaryDark,
    onPrimary = KhlOnPrimaryDark,
    primaryContainer = KhlPrimaryContainerDark,
    onPrimaryContainer = KhlOnPrimaryContainerDark,
    secondary = KhlSecondaryDark,
    onSecondary = KhlOnSecondaryDark,
    secondaryContainer = KhlSecondaryContainerDark,
    onSecondaryContainer = KhlOnSecondaryContainerDark,
    surface = KhlSurfaceDark,
    onSurface = KhlOnSurfaceDark,
    surfaceVariant = KhlSurfaceVariantDark,
    onSurfaceVariant = KhlOnSurfaceVariantDark,
    outline = KhlOutlineDark,
    error = KhlErrorDark,
)

/** Applies the user's theme settings (mode + dynamic color) app-wide. */
@Composable
fun KhlTheme(
    settings: Settings,
    content: @Composable () -> Unit,
) {
    val darkTheme = when (settings.themeMode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.LIGHT -> false
        ThemeMode.DARK -> true
    }
    val context = LocalContext.current
    val colorScheme = when {
        settings.dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S ->
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        darkTheme -> DarkColors
        else -> LightColors
    }
    MaterialTheme(
        colorScheme = colorScheme,
        typography = KhlTypography,
        content = content,
    )
}
