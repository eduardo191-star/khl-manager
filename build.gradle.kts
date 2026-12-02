// Top-level build file. Plugins are declared in gradle/libs.versions.toml
// and applied per-module with their alias (aliases must be present here as
// `apply false` when the module applies them transitively).
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.compose) apply false
    alias(libs.plugins.kotlin.serialization) apply false
}
