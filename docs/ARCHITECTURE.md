# Architecture

Multi-module Gradle project (AGP + Kotlin DSL). Dependencies flow strictly
downwards; nothing in `core/*` knows about Compose or the UI.

```
                 ┌────────────────────────────────────────────┐
                 │ :app                                       │
                 │  ui/ (Compose screens + ViewModels)        │
                 │  domain/usecase/ (application logic)       │
                 │  boot/ (BootReceiver + ElevationService)   │
                 │  KhlApp.Graph (service locator)            │
                 └───────────────┬────────────────────────────┘
                                 │ depends on
   ┌──────────────┬──────────────┼───────────────┬───────────────┐
   ▼              ▼              ▼               ▼               ▼
:core:root   :core:modules  :core:superuser  :core:log     :core:settings
   │              │              │
   └──────┬───────┴───────┬──────┘
          ▼               ▼
    :core:shell      :core:system
          │
          ▼
    :core:common (pure Kotlin helpers)
```

## Modules

| Module | Type | Responsibility |
|---|---|---|
| `:app` | android.application | Compose UI, navigation, boot components, DI graph, domain use cases, native build of the root engine |
| `:core:common` | kotlin jvm | Formatters, Flow helpers (no Android) |
| `:core:shell` | kotlin jvm | `Shell`/`ShellResult`: the only code that spawns processes |
| `:core:root` | android.library | `RootExecutor` + `KhleakRootExecutor` (talks to rootd via libkhl.so), `RootPaths` |
| `:core:modules` | android.library | KernelSU-compatible module model, repository, installer |
| `:core:superuser` | android.library | Policy model + JSON codec, installed-apps provider |
| `:core:log` | android.library | Single app log store with rotation |
| `:core:system` | android.library | System properties (reflection) + device info |
| `:core:settings` | android.library | SharedPreferences-backed settings with StateFlow |

## Native (root engine)

`app/src/main/cpp/khleak/` contains the full C sources of the khleak root
engine (elevation chain, rootd daemon + watchdog, su client, setprop, plant).
`CMakeLists.txt` builds them with the NDK as a **PIE executable** named
`libkhl.so` (shared objects lack `PT_INTERP` and cannot be exec'd; executables
named `lib*.so` are packaged by AGP into jniLibs and extracted to
`nativeLibraryDir` thanks to `useLegacyPackaging = true`).

At runtime the app never links against it — it only `exec()`s it:

```
$nativeLibraryDir/libkhl.so root --daemon      # elevation
$nativeLibraryDir/libkhl.so su -c "<command>"  # root commands
$nativeLibraryDir/libkhl.so su-install         # su wrapper
```

## Layers

- **ui/**: Compose screens + ViewModels. ViewModels only call use cases.
- **domain/usecase/**: one file per feature area; thin, testable application
  logic over the core services.
- **core/**: framework-facing services (shell, root transport, module
  repository, policy store, logs, settings).

Shared helpers live in `core/shell` (process execution), `core/common`
(formatting/flow) and `ui/VmFactory` (ViewModel construction) so no logic is
duplicated across screens.
