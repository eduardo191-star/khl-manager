import java.io.File

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "com.khlsu.manager"
    compileSdk = 35
    ndkVersion = "27.0.12077973"

    defaultConfig {
        applicationId = "com.khlsu.manager"
        minSdk = 26
        targetSdk = 35
        versionCode = 100
        versionName = "1.0.0"

        ndk {
            // The root engine is arm64-only (lagos is aarch64).
            abiFilters += listOf("arm64-v8a")
        }

        externalNativeBuild {
            cmake {
                cppFlags += ""
                arguments += listOf(
                    "-DANDROID_STL=none",
                    "-DCMAKE_BUILD_TYPE=Release",
                )
            }
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    signingConfigs {
        getByName("debug") {
            // CI decodes the signing JKS from repo secrets (ANDROID_JKS_BASE64)
            // and points ANDROID_KS_FILE at it, so every build is signed with
            // the same key and updates install in place. Without those env
            // vars (local builds) Gradle falls back to its auto-generated
            // debug keystore.
            val ksFile = System.getenv("ANDROID_KS_FILE")
            if (ksFile != null && File(ksFile).exists()) {
                storeFile = File(ksFile)
                storePassword = System.getenv("ANDROID_KS_STORE_PASS") ?: "android"
                keyAlias = System.getenv("ANDROID_KS_KEY_ALIAS") ?: "androiddebugkey"
                keyPassword = System.getenv("ANDROID_KS_KEY_PASS") ?: "android"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            // Sideload-only app: sign release builds with the debug key so the
            // APK produced by CI is directly installable.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        jniLibs {
            // The bundled root binary (libkhl.so) must exist as a real file in
            // nativeLibraryDir so the app can exec() it.
            useLegacyPackaging = true
        }
    }
    lint {
        // shortService foreground type and similar modern APIs are gated at
        // runtime, not compile time; don't fail release builds on NewApi.
        checkReleaseBuilds = false
        abortOnError = false
    }
}

dependencies {
    implementation(project(":core:common"))
    implementation(project(":core:shell"))
    implementation(project(":core:root"))
    implementation(project(":core:modules"))
    implementation(project(":core:superuser"))
    implementation(project(":core:log"))
    implementation(project(":core:system"))
    implementation(project(":core:settings"))

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.annotation)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.material.icons)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.kotlinx.serialization.json)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
