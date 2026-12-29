# Findings — 2026-12-28

We inspected installed packages, binaries and selected local logs on Windows 11 (build 26100)
on 2026-12-28. The findings cover the versions and files inspected. Our inspection used static
analysis and local records. Network traffic and live behavior are outside its scope.

## 1. Claude Desktop — "Umber Finch" (Windows Store 19.56994.1.0)

The installed app package on the test machine was Store version 19.56994.1.0
(`app.asar`, 150 MB). The local package was later removed. This section records
observations from the original inspection. The archive is unavailable for a repeat scan.

### Evidence in the package

- `resources/umber-finch.bin`: 254,789 bytes, SHA-256
  `2cc5e41c52ae2337075a7d28574760d62bd96520db93f35fa37d55c605c0d2f1` (matches the asar index).
  The bytes had measured entropy of 8.0. The inspection found no WebAssembly magic bytes or
  readable strings.
- The inspection located calling code in `.vite/build/index.chunk-ck6djmjl.js` (9,696 bytes) and
  `.vite/build/heavy-work-worker/heavyWorkWorker.js` (about 1.18 MB).
  `device_check_token` also appeared in `ion-dist.asar`.

### Trigger and gates in the local code

- Phases: `sign_in`, `launch`, `grant`. The 24-hour time check applies to `launch`; sign-in and
  grant have separate paths.
- Conditions: first-party session (`type === "1p"`), remote gate flag `4002574122`, organization
  eligibility (not HIPAA-regulated and without customer key; the list is filtered to the current
  organization before taking up to 16 IDs), and essential telemetry not disabled.
- Request: `POST {api}/api/organizations/{org}/device_check_token` with `sync: {p:4, f:3010}`.
  Response carries the field checklist (`v`), a gate (`g`) and an optional `w`.
- The client collects only requested fields; fields are split into `facts` and `given` (sensitive:
  `d10, d25, d28, d31, d130, d222–d226`).
- Input activity (5 s, app window): `d176` counts four event buckets — `rawKeyDown`; `keyDown`
  and `mouseDown` combined; `mouseMove`; `mouseWheel` — and `d177` puts that combined
  key-down/mouse-down count into three time buckets. Counts only: no characters or coordinates.
- Hardware proof uses field `d39` with a P-384 key (`umber-finch-p384`); `d129` is a separate
  branch for local random state. The worker code calls WebAssembly with `grant` and `challenge`.
  The request code constructs `a:2` and `a:3` messages.

### Fields seen in the protocol chunk (not exhaustive)

OS version and architecture, ARM64 translation, CPU model/cores, RAM, GPU vendor/device/driver,
display parameters, color depth, uptime, locale/country/languages/timezone, battery, idle time,
devtools open, non-default data directory, volume capacity (`d59`: total blocks × block size),
BIOS `SystemProductName`/`SystemManufacturer` from `HKLM\HARDWARE\DESCRIPTION\System\BIOS`,
elevated token, remote session, `--startup` argument, app version, hours since build,
main-bundle start time.

### Execution on the test machine

No log entries mentioning `umber` / `device_check` were found in the app's logs, and the app had not
run for days. Whether the module executed there is therefore unverified.

Follow-up on 2026-12-28. The local history checker read eight logs across three selected Claude
data folders. It found zero lines matching the Umber Finch worker-start marker. The three
record names checked were absent from those folders, and two folders had no readable logs.
The build associated with the logs was not established. Activity outside the files read
remains unknown.

## 2. Other coding agents tested

| App (version) | What was found | Input / security checks |
|---|---|---|
| **Command Code CLI** (1.100.3, `dist/cli.mjs`) | `recordCliFingerprint()` → `gatherRawSignals()` → `buildMachineFingerprint()`: `thumbmark` = salted SHA-256 of `machineId\|MACs\|hostname\|cpuModel`; `components` include salted hashes of `machineId` (read via `reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid`), MAC addresses, OS user, hostname, `git config user.email`, plus platform, arch, OS release, CPU model/count, RAM, container flag and timezone. The code prepares an authenticated POST when telemetry is enabled. Delivery remains untested. (The `^0.2.8` string in the tree belongs to a clipboard dependency; the CLI package is 1.100.3.) | No TPM, BitLocker, Defender, input or hooks |
| **DeepSeek Harness** (asar 233 MB) | OpenTelemetry + product analytics: the bundle defines event fields that include `device_id` (local device-grant id, not MachineGuid), `user_id`, `app_version`, host snapshot (`os_version_full`, `os_build`, `os_arch`, `cpu_physical_core_count`). `auth_exchange` prepares `device_id`, `device_model` (`platform-arch`) and `os_version`. The `@opentelemetry/resources` `getMachineId-win.js` (reads MachineGuid via `reg.exe`) is bundled; the app's own code does not reference `hostDetector`; whether the OpenTelemetry SDK's default resource detection enables it is unresolved. The string `manage-bde` appears only inside a command list. | No TPM/Defender/input/hook code found |
| **Antigravity** (IDE + hub) | IDE `main.js` contains VS Code-style helpers: one hashes network/MAC addresses and one reads the SQM registry id (`Software\Microsoft\SQMClient`); a combined identifier was not established. `app.asar` (8 MB) uses `rawKeyDown`/`keyDown` only in browser-stream / computer-actuator code (CDP input injection into the browser it controls). `agy.exe` contains the strings `MachineGuid` and `Cryptography` (×2), `ProxyEnable` (×4), and a user32 import-name list including `GetAsyncKeyState`/`SetWindowsHookEx`; no usage context was established (two API names alone show no capture). | No TPM, BitLocker or Defender strings |
| **Codex** (Store 26.1218.6710.0) | In the 28 MB app archive, automation code uses an installation ID and "fingerprint" appears in error grouping and biometrics/PDF contexts. The native scan found hardware-related strings in `chrome.dll`. | Keyboard API names in several native files. See offsets below. |
| **Qwen Code** (0.27.0) | Bundles `_QwenLogger`: code prepares usage requests to `gb4w8c3ygj-default-sea.rum.aliyuncs.com` (Alibaba Cloud RUM) with a persistent installation ID read from `~/.qwen/installation_id`, a session id and `user-<installationId>`; enabled by default (`privacy.usageStatisticsEnabled ?? true`), overridden by `QWEN_USAGE_STATISTICS_ENABLED`. OTel machine-id helper bundled. The bundle reads the usage-statistics setting separately from general telemetry. | No TPM, BitLocker, Defender, input or hooks |
| **Pi** (1.5.0) | `enableInstallTelemetry` defaults true: install/update GET to `https://pi.dev/api/report-install` includes the version in the query and a User-Agent with platform, runtime and CPU architecture; `PI_TELEMETRY` overrides the setting, `PI_OFFLINE` skips the request; `enableAnalytics` default false. `deviceId` is a random UUID in `~/.pi/agent/settings.json`, created only when a provider sign-in needs it (used as the agent host ID in the ChatGPT sign-in code and stripped from bug reports). No hardware ids. | No TPM, BitLocker, Defender, input or hooks |
| **Claude Code** (native `claude.exe` of the extension) | One `MachineGuid` string; API error codes including `device_check_unavailable`; no local device-check implementation observed. | No TPM/BitLocker/Defender strings |
| **OpenCode Desktop** (2.2.5 for Windows) | The app archive includes the OpenTelemetry Windows machine-ID helper. The bundled CLI contains a registry query for `MachineGuid` and the path `/etc/machine-id`. See the package evidence below. | Input API names in two executables. No Umber Finch markers in the 14 native files or `app.asar`. |
| Other apps | Anytype and Western Digital Discovery bundle `systeminformation` (`osinfo.js` reads MachineGuid and `Win32_ComputerSystemProduct`); VS Code `node_modules.asar` has a proxy resolver reading `ProxyEnable`; Claude `ion-dist.asar` contains `ProxyEnable`. | Library-level only |

### Native files in the Windows packages

We searched for the scanner's 19 literal markers in ASCII and UTF-16LE. The counts below
include bundled libraries and utilities. We inspected files without launching the apps.
Offsets are zero-based bytes from the start of each file.

| Windows installation | Native files checked | Matches worth inspecting |
|---|---:|---|
| Codex Store 26.1218.6710.0, under `app/` | 104 | Only `chrome.dll` matched `MachineGuid`, `Win32_BIOS` or `Tbsi_`. Seven files matched `GetAsyncKeyState` and six matched `SetWindowsHookEx`. |
| OpenCode Desktop 2.2.5, under `ai.opencode.desktop/` | 14 | Only `resources/opencode-cli.exe` matched `MachineGuid`. `OpenCode.exe` matched both input API names. A bundled `OpenConsole.exe` also matched `SetWindowsHookEx`. |

These 118 files were the installed `.exe`, `.dll` and `.node` files under those roots.
Separate Codex runtime packages were outside the scan. None of the 118 matched
`umber-finch`, `umberFinch` or `device_check_token`.

We also scanned both Codex archives. `app.asar` had no matches for the 19 markers.
The only match in `webview.asar` was `manage-bde` at byte 194473053, between
`makecab` and `mapadmin` in a list of command names.

| Codex file relative to `app/` | SHA-256 | Selected observations |
|---|---|---|
| `Codex.exe` | `c49fc4925b263b980df27b8f59210a0f7c2a7b23165d9dbedeea1ce70ad2f7f7` | No matches for the 19 markers. |
| `resources/codex.exe` | `354298e06c4272b6e5413bfd0554bc8f35e7862bc0dabe432909948964751beb` | `ProxyEnable` at 331865779 and `IsDebuggerPresent` at 340352668. |
| `chrome.dll` | `be8f4aaea1c13b009c72e8206a3d6c1e049c3d5e3eb620aa720003a21c35a862` | UTF-16LE `MachineGuid` at 312499328 and `Win32_BIOS` at 292766002. ASCII `Tbsi_GetDeviceInfo` at 329355630. |
| `resources/native/windows-account.node` | `2ac2aaf4b148b163786d9ecdb8ff38083542f1c696935e2f63c119f316b0b015` | `GetAsyncKeyState` at 1351632 and `SetWindowsHookExW` at 1351690. |

The scanner matches substrings. For example, the first `SetWindowsHookEx` match in
`chrome.dll` is part of `SetWindowsHookEx.Result`. We did not trace calls from these
matches or establish keyboard monitoring, device identifiers read at runtime or transmission.

### OpenCode Desktop 2.2.5 on the Windows test machine

The manifest inside `resources/app.asar` identifies the installed app as `@opencode/desktop`
version 2.2.5. We inspected the launcher, the app archive and the bundled CLI.

| File | SHA-256 | Observed in the file |
|---|---|---|
| `OpenCode.exe` | `ba01eb958df2cee824a3c50f830a16f428d5879171f047d59379ec1415872789` | The strings `GetAsyncKeyState` and `SetWindowsHookEx`. Call sites were outside this check. |
| `resources/app.asar` | `828c2d38f7611a4ed8bdf21dad3bd1b6702f9ac169a0683f530ef6f8b3fcf1da` | The OpenTelemetry member `build/esm/detectors/platform/node/machine-id/getMachineId-win.js` contains `MachineGuid` at archive byte offset 4493543. Parallel builds of the same helper are bundled. |
| `resources/opencode-cli.exe` | `b54a65ca290ace6770d2aaa02df9319b98886c242a7fa0b68d2c45439e7862b4` | `MachineGuid` at byte offset 130766305, in a query of `HKLM\\SOFTWARE\\Microsoft\\Cryptography`. The path `/etc/machine-id` appears at offset 130765928. |

The renderer's `manage-bde` match is an entry in a command-name list. The check found no
BitLocker call at that match. The three files had no `umber-finch`, `umberFinch` or
`device_check_token` matches in ASCII or UTF-16LE. Whether this installation read or sent the
machine identifier remains unverified. The check examined package files only.

### Command Code artifact follow-up (2026-12-28)

The installed package manifest reported Command Code CLI 1.100.3. On Windows, the SHA-256
of its `dist/cli.mjs` was `3d68ac99d186615cff8db44c3354816e916e28e535a87e2b363f774f18f1fd36`.
The following byte offsets are zero-based.

| Code marker | Byte offset |
|---|---:|
| `function gatherRawSignals(` | 1242128 |
| `function isTelemetryEnabled(` | 1244008 |
| `function recordCliFingerprint(` | 1244326 |
| `body:{thumbmark:o,components:r}` | 1244583 |

The function checks telemetry and authentication before building the fingerprint and preparing
the request. An authenticated comparison with telemetry enabled and disabled remains pending.

### VS Code extensions (installed versions, 2026-12-28)

Findings from the extension bundles themselves (agents that ship a CLI binary also carry the
binary findings above). Codex had no VS Code extension installed; only its Store app was
inspected.

- **Cline** (`saoudrizwan.claude-dev` 4.1.30): bundles `node-machine-id` (`REG.exe QUERY ...
   Cryptography /v MachineGuid`, `/etc/machine-id` fallback) as `machineId`; PostHog client with
   `host: https://data.cline.bot` in extension and webview. Sentry code is also present.
- **Command Code** (`commandcode.commandcode-vscode` 0.2.7): `dist/extension.js` contains the same
   `buildMachineFingerprint` / `recordCliFingerprint` as the CLI (salted hashes of MachineGuid,
   MACs, OS user, hostname, git email, plus platform/CPU/RAM/timezone) and `commandcode.ai`
   endpoints; activation of that code from the extension was not established.
- **Kilo Code** (`kilocode.kilo-code` 7.11.3): extension sets `KILO_TELEMETRY_HOST_DISABLED` from
   VS Code's `isTelemetryEnabled`; endpoints include `api.kilo.ai`, `app.kilo.ai` and
   `ingest.kilosessions.ai`; no MachineGuid read found in the extension bundle; the bundled
   `bin/kilo.exe` has a `machineId` field.
- **Claude Code** (`anthropic.claude-code` 2.1.358): the extension uses VS Code's
   `env.machineId` for experiment gates. We inspected the native `claude.exe` separately.
- **Antigravity** (`google.google-antigravity` 1.14.0): no MachineGuid/SQM/WMI markers in its
   entry bundle; the bundle is a bridge with Codeium/Jetski protobuf code.

### Input events and keyboard hooks (as of 2026-12-28)

- **Umber Finch (Claude Desktop)**: in the local 19.56994.1.0 chunk, `d176` counts four event
  buckets during a 5-second window (`rawKeyDown`; `keyDown`+`mouseDown` combined; `mouseMove`;
  `mouseWheel`) and `d177` puts the combined key-down/mouse-down count into three time buckets.
  The handler increments counters by event type. It omits characters and coordinates.
- **Antigravity**: `rawKeyDown`/`keyDown` appear only in browser-stream / computer-actuator code,
  where the extension dispatches CDP input events to the browser it controls — not system-wide
  input capture.
- **Antigravity hub (`agy.exe`)**: strings `GetAsyncKeyState` and `SetWindowsHookEx` appear in a
  user32 import-name list; no call sites were established.
- **Codex and OpenCode Desktop**: the [native scan](#native-files-in-the-windows-packages)
  found input API names. We did not establish event counting in either app.

## 3. Marker reference

| Marker | What it does | Data |
|---|---|---|
| MachineGuid | Reads `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | Stable Windows install id |
| SQMClient | Reads `HKLM\SOFTWARE\Microsoft\SQMClient\MachineId` | Stable Windows telemetry id |
| Win32_ComputerSystemProduct / Win32_BIOS | WMI: UUID, serial, vendor, BIOS | Hardware id |
| Tbsi_ / Get-Tpm | TPM API / PowerShell cmdlet | TPM state/keys |
| GetAsyncKeyState | Polls key state in the session | Keys/buttons while running |
| SetWindowsHookEx | Installs a global keyboard/mouse hook | Keystrokes if used |
| rawKeyDown (Antigravity) | CDP input events to its controlled browser | Not system-wide input |
| ProxyEnable | Reads `HKCU\...\Internet Settings` | Proxy configuration |
| Win32_EncryptableVolume / manage-bde | BitLocker status | Encryption status only |
| Get-MpComputerStatus / Get-MpPreference | Defender status/config | Defender state |
| Win32_DeviceGuard | VBS/HVCI state | Security state |
| CheckRemoteDebuggerPresent / IsDebuggerPresent | Anti-debugging check | Debugger presence |

## 4. Limits

- Static string matches can be dead code, library defaults or unrelated text. Inspect the caller
  to establish what the code can do. A negative result covers only the files and markers checked.
  The default scanner skips documentation files and its own source.
- A package can contain code for a server-controlled feature even if the feature never runs.
- The Linux watcher matches command lines, so its alerts say "command line references" rather than
  "read"; `echo /etc/machine-id` is ignored, real readers and non-help tool runs are flagged. It
  can miss short-lived or in-process operations. Alert emails include sanitized command arguments
  only when the user opts in.

## 5. Tool design credits

The README credits [LayoutXML](https://github.com/LayoutXML/Umber-Finch-check) for the idea of
checking local history and [LiteLoaderCC](https://github.com/LiteLoaderCC/claude-risk-control-report)
for the versioned evidence format.
