# Module format (KernelSU/ksud compatible)

KhlSU installs and manages the same module zips as KernelSU and Magisk.

## Zip layout

```
module.zip
├── module.prop          # required
├── customize.sh         # optional installer script (preferred)
├── uninstall.sh         # optional, runs on removal
├── action.sh            # optional, adds an "Action" button
├── system.prop          # optional resetprop file
├── sepolicy.rule        # optional SELinux rules (daemon-side)
├── webroot/             # optional WebUI (index.html entry point)
├── system/              # systemless overlay tree
└── META-INF/            # ignored
```

## module.prop

```
id=example            # ^[a-zA-Z][a-zA-Z0-9._-]+$ (validated)
name=Example Module
version=v1.0
versionCode=1
author=someone
description=What it does
```

## Install flow (boot mode, identical semantics to ksud)

1. `module.prop` is read from the zip; the id is validated.
2. Files are extracted to `/data/adb/modules_update/<id>`.
3. `customize.sh` runs with the ksud-compatible environment:
   - variables: `KSU`, `KSU_VER`, `KSU_VER_CODE`, `MAGISK_VER`,
     `MAGISK_VER_CODE`, `MODPATH`, `ZIPFILE`, `NVBASE`, `BOOTMODE`,
     `OUTFD`, `ARCH`, `API`, `IS64BIT`
   - functions: `ui_print`, `abort`, `set_perm`, `set_perm_recursive`,
     `mktouch`, `mark_remove`, `grep_prop`, `grep_get_prop`
   (see `app/src/main/assets/installer.sh`)
4. The `update` flag is touched in `/data/adb/modules/<id>` and the new
   `module.prop` is mirrored there; the old copy in `modules_update` wins on
   the next boot.

## Flag files

| File | Meaning |
|---|---|
| `disable` | module skipped on boot (toggle in the UI) |
| `update`  | pending update from `modules_update` |
| `remove`  | module deleted on next boot |
| `skip_mount` | do not mount the module's `system/` overlay |

## WebUI

If `webroot/index.html` exists, the Modules screen shows a **WebUI** button
that opens `WebUiActivity`. The page gets `window.ksu` with the KernelSU
manager bridge API (`exec`, `spawn`, `toast`, `fullScreen`, `moduleInfo`,
`listPackages`, `getPackagesInfo`, `exit`) — existing KernelSU module UIs run
unmodified.
