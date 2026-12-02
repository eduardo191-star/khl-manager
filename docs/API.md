# KhlSU API

Two surfaces: the **su command interface** any app can use, and the
**daemon ↔ manager protocol** that implements the Magisk-style grant flow.

## 1. su command interface (what apps call)

Apps request root exactly like with Magisk/KernelSU — by executing `su`:

```
su                     # interactive root shell (pty)
su -c "<command>"      # one-shot command, exit code preserved
su <uid> -c "<cmd>"    # run as a specific uid (default 0)
su -Z <context> ...    # SELinux context for the exec
su -t <pid> ...        # join the mount namespace of <pid>
su -g <gid>,<gid> ...  # supplementary groups
su -d                  # drop root capabilities after switching
su -v / -V             # version string / version code
```

Semantics mirror MagiskSU (getopt_long parsing, `--` ends options,
POSIXLY_CORRECT stops at the first unknown option). The exit code of the
root command travels back through a `SCM_RIGHTS` pipe, so
`su -c "exit 3"` returns 3.

Transport: the su client talks to the **rootd** daemon over a local
abstract-namespace UNIX socket. The daemon authenticates the caller with
`SO_PEERCRED` — the *caller's* uid decides the policy, never the requested
target uid.

## 2. Grant flow (Magisk-style prompt)

```
app (uid 10xxx)          rootd (uid 0)                KhlSU manager
      │  su -c "id"  ──────▶│                              │
      │                     │ policy.vmap lookup           │
      │                     │ ├─ allow → exec              │
      │                     │ ├─ deny  → exit 1            │
      │                     │ └─ unknown:                  │
      │                     │   write requests/<c>.req     │
      │                     │   am broadcast ─────────────▶│ notification
      │                     │   poll requests/<c>.rsp      │ → prompt
      │                     │                              │ user decides
      │                     │◀─────── allow/deny rsp ──────│ (+ policy)
      │◀── output / exit ───│                              │
```

- uid **0** and **2000** (shell/adb) are always trusted.
- Everyone else goes through the policy; no answer within
  `REQUEST_TIMEOUT_SECONDS` (60 s) means deny.
- The request file (`requests/<cookie>.req`) contains
  `uid=`, `pid=`, `package=` (from `/proc/<pid>/cmdline`) and `command=`.
- The answer file's first line is `allow` or `deny`. Both files are
  deleted by the daemon after the decision.

## 3. Policy files (root-owned, `/data/adb/khlsu/`)

**policy.json** — rich document written by the manager:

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

**policy.vmap** — flat map the daemon reads on every request (generated
from policy.json by the manager; one line per uid, most permissive wins on
shared uids):

```
# <uid> <allow|deny> <until_epoch_ms; 0 = forever>
10042 allow 0
10100 deny 0
10058 allow 1767225600000
```

An expired `until` counts as *unknown* and triggers a new prompt.

**Grant scopes** (what the prompt offers):

| Scope | Effect |
|---|---|
| Only this time | answers the request, nothing persisted |
| 10 minutes | `until = now + 600000` in both policy files |
| Forever | `until = 0`, persists until revoked in the UI |

## 4. Module WebUI bridge (`window.ksu`)

Module `webroot/index.html` pages get the KernelSU-compatible bridge:

| API | Behaviour |
|---|---|
| `ksu.exec(cmd)` | synchronous, returns stdout |
| `ksu.exec(cmd, cb)` / `ksu.exec(cmd, {cwd, env}, cb)` | `cb(code, out, err)` |
| `ksu.spawn(cmd, argsJson, options, cb)` | `cb.stdout/stderr.emit('data', …)`, `cb.emit('exit', code)` |
| `ksu.toast(msg)` | Android toast |
| `ksu.fullScreen(bool)` / `ksu.enableEdgeToEdge(bool)` | immersive toggles |
| `ksu.moduleInfo()` | `{moduleDir, …module.prop}` JSON |
| `ksu.listPackages(type)` / `ksu.getPackagesInfo(json)` | legacy package APIs |
| `ksu.pm()` | `version()` = 1, `listPackages(type)`, `getPackagesInfo(json)` (multi-user, `userId` included) |
| `ksu.io()` | `version()` = 1, `File(path)`, `FileInputStream()`, `FileOutputStream()`, `RandomAccessFile()` — root-privileged file API with stream handles (max 50 streams / 30 RAF handles) |
| `ksu.exit()` | closes the WebUI activity |

WebUI assets are served through a root-backed virtual host
(`https://mui.khlsu.local/...`, port of KernelSU's `SuFilePathHandler`): the
app sandbox cannot read `/data/adb/modules/*/webroot`, so every request is
read via the root shell and served with the right MIME type. Path traversal
outside the module webroot is rejected. App icons are available to pages as
`ksu://icon/<packageName>` (PNG).

All commands executed from a WebUI run through the same root transport and
are subject to the same logging as su requests.

## 5. Manager internals (for contributors)

- Kotlin: `core/root/RootPaths` (all paths), `core/superuser/`
  (`PolicyRepository`, `RootRequestRepository`), app-side
  `superuser/RootRequestReceiver` + `ui/superuser/RootRequestActivity`.
- C: `app/src/main/cpp/khleak/khlsu_policy.c` (lookup + interactive wait),
  hooked in `rootd.c`'s `handle_client` before any su exec.
