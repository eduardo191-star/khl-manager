# KhlSU

Root manager for the **khleak/rootd** engine (Moto G06 `lagos`, CVE-2026-98260
port) with a KernelSU-compatible UX: status, superuser authorization, module
manager and module WebUIs.

Built with Kotlin + Jetpack Compose + AGP (Gradle Kotlin DSL). CI builds debug
and release APKs on every push and publishes releases on `v*` tags.

## Screens

| Screen | What it does |
|---|---|
| **Status** | rootd daemon state, SELinux mode, kernel/device info, one-tap elevation, su wrapper install/remove |
| **Superuser** | Per-app root authorization (allow/deny), persisted as JSON at `/data/adb/khlsu/policy.json` |
| **Modules** | KernelSU-format module manager: list, enable/disable, uninstall, install zips, run `action.sh`, open module WebUIs |
| **Logs** | App operation log + filtered system logcat |
| **Settings** | Theme (system/light/dark), dynamic color, boot behaviour, binary path override |

## Boot flow

`BootReceiver` (BOOT_COMPLETED / MY_PACKAGE_REPLACED) → `ElevationService`
(foreground, `shortService`) → runs the bundled binary:

```
libkhl.so root --daemon      # elevation chain (~1 min)
libkhl.so su-install         # optional, per settings
```

The binary ships inside the APK as `jniLibs/arm64-v8a/libkhl.so` with
`useLegacyPackaging = true` so it lands as a real executable file in the app's
`nativeLibraryDir` (`apk_data_file` — the only location untrusted apps may
`exec`, since `app_data_file execute_no_trans` is a policy neverallow).

## Module compatibility (KernelSU/ksud semantics)

Module zips follow the KernelSU/Magisk layout:

- `module.prop` with `id`, `name`, `version`, `versionCode`, `author`,
  `description`; ids validated against `^[a-zA-Z][a-zA-Z0-9._-]+$`.
- Installed to `/data/adb/modules_update/<id>`, `update` flag touched and
  `module.prop` mirrored into `/data/adb/modules/<id>` (applies on reboot).
- `customize.sh` runs with the ksud-compatible environment:
  `KSU`, `KSU_VER`, `KSU_VER_CODE`, `MAGISK_VER`, `MAGISK_VER_CODE`,
  `MODPATH`, `ZIPFILE`, `NVBASE`, `BOOTMODE`, `OUTFD`, plus `ui_print`,
  `abort`, `set_perm`, `set_perm_recursive`, `mktouch`, `grep_prop` helpers.
- Flag files identical to ksud: `disable`, `update`, `remove`,
  `skip_mount`; optional `webroot/` (WebUI), `action.sh`, `uninstall.sh`,
  `system.prop`, `sepolicy.rule`, `system/`.

### WebUI bridge

Module `webroot/index.html` opens in `WebUiActivity` with the `window.ksu`
bridge compatible with the KernelSU manager:

- `ksu.exec(cmd)` → stdout string
- `ksu.exec(cmd, cb)` / `ksu.exec(cmd, {cwd, env}, cb)` → `cb(code, out, err)`
- `ksu.spawn(cmd, argsJson, options, cb)` → `cb.stdout/stderr.emit('data')`,
  `cb.emit('exit', code)`
- `ksu.toast(msg)`, `ksu.fullScreen(bool)`, `ksu.enableEdgeToEdge(bool)`
- `ksu.moduleInfo()` → module.prop + `moduleDir`
- `ksu.listPackages(type)` / `ksu.getPackagesInfo(json)` (deprecated API kept)
- `ksu.exit()`

Not implemented (yet): `ksu.io()` and `ksu.pm()` sub-APIs and the chunked
download interface.

## Superuser policy contract

`/data/adb/khlsu/policy.json`:

```json
{
  "version": 1,
  "defaultPolicy": "deny",
  "apps": [
    {"packageName": "com.example.app", "uid": 10042,
     "policy": "allow", "until": 0, "logging": true, "notification": true}
  ]
}
```

The manager writes this file through the root executor. Enforcement happens
in rootd (client uid → decision) — see the khleak repo for the daemon side.

## Architecture

```
app/src/main/java/com/khlsu/manager/
├── KhlApp.kt              # service locator (Graph)
├── MainActivity.kt        # single-activity Compose host
├── boot/                  # BootReceiver + ElevationService
├── core/
│   ├── shell/             # Shell/ShellResult: the only place that exec()s
│   ├── root/              # RootExecutor, KhleakRootExecutor, RootPaths
│   ├── modules/           # Module model, prop parser, repo, installer
│   ├── superuser/         # policy model, JSON codec, app list provider
│   ├── log/               # LogManager (single log store)
│   ├── system/            # Props + SystemInfo
│   └── settings/          # SettingsRepository + ThemeMode
├── ui/
│   ├── theme/ navigation/ components/   # shared UI layer
│   ├── status/ superuser/ modules/ logs/ settings/
│   └── VmFactory.kt       # one ViewModel factory for every screen
└── util/                  # Formatters, FlowExt
```

Dependencies are declared in `gradle/libs.versions.toml` (version catalog)
with a mirrored machine-readable list in `gradle/dependencies.json`; both
resolve from Google Maven and Maven Central.

## Building

```
./gradlew assembleDebug          # CI: .github/workflows/build.yml
./gradlew assembleRelease        # release signed with the debug key (sideload)
```
