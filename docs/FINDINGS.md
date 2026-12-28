# Findings — 2026-12-28

Scope: static, read-only inspection of installed packages and binaries on a Windows 11 (build
26100) test machine on 2026-12-28, plus public disclosures. No code from the inspected packages was
executed, no network traffic was intercepted, and no personal data from the test machine is
included here. Findings describe specific versions on that date; software changes.

## 1. Claude Desktop — "Umber Finch" (19.56994.1.0 local package; 20.3155.1 public wrapper)

The installed app package on the test machine was Store version 19.56994.1.0 (`app.asar`,
150 MB); a separate public macOS inspection of 19.56994.1 reports the same 254,789-byte file
size. The package was later uninstalled/updated on the test machine, so local evidence below
comes from the read-only inspection done before that. Details taken from the public 20.3155.1
wrapper are labelled as such; the two builds are not assumed identical.

### Evidence in the package

- `resources/umber-finch.bin`: 254,789 bytes, SHA-256
  `2cc5e41c52ae2337075a7d28574760d62bd96520db93f35fa37d55c605c0d2f1` (matches the asar index).
  Entropy 8.0; no wasm magic, no readable strings — encrypted payload, decryptable only with a
  server-provided grant.
- Calling code: `.vite/build/index.chunk-ck6djmjl.js` (9,696 B; protocol and gates) and
  `.vite/build/heavy-work-worker/heavyWorkWorker.js` (~1.18 MB; collectors and worker).
  `device_check_token` also appears in `ion-dist.asar`. (The public 20.3155.1 wrapper is a
  different, 9,693-byte file.)
- Public verification note: the original Windows 19.56994.1.0 archive, digest and wrapper were
  not published by us; the local digests above are our own measurement on the test machine.

### Trigger and gates (local 19.56994.1.0 chunks; public 20.3155.1 wrapper)

The local chunks and the public 20.3155.1 wrapper (`evidence/umber-finch/20.3155.1/wrapper.js`)
support the following, with build-specific reading:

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
  local-random-state branch. The worker runs the wasm with `grant`/`challenge`; the report is
  sent as `a:2`/`a:3` messages. The embedded notice reads "Anti-fraud code that belongs to
  Anthropic…".

### Fields seen in the protocol chunk (not exhaustive)

OS version and architecture, ARM64 translation, CPU model/cores, RAM, GPU vendor/device/driver,
display parameters, color depth, uptime, locale/country/languages/timezone, battery, idle time,
devtools open, non-default data directory, volume capacity (`d59`: total blocks × block size),
BIOS `SystemProductName`/`SystemManufacturer` from `HKLM\HARDWARE\DESCRIPTION\System\BIOS`,
elevated token, remote session, `--startup` argument, app version, hours since build,
main-bundle start time.

### Public reports (not re-verified locally)

- Reverse-engineering writeups (LiteLoaderCC) report 153 native queries and a 136-field report
  generated in memory during an **offline** Windows 20.3155.1 test, including machine/product
  IDs, TPM keys, Windows security state (Defender, Secure Boot, TPM, BitLocker status),
  proxy/hosts/VPN indicators, VM/cloud and anti-debug/hook checks. This is not established as a
  maximum, a routine upload, or collection on the test machine.
- Anthropic staff (Addy Osmani, 2026-12-27) said it was a test on some accounts to catch account
  farms/resellers, that it did not read chats, and that the test was turned off; the issue
  thread attributes the shutdown to Anthropic. The removal record covers Windows x64 and
  macOS arm64 in 20.3155.2. We could not independently check the server setting.

### Execution on the test machine

No log entries mentioning `umber` / `device_check` were found in the app's logs, and the app had not
run for days. Whether the module executed there is therefore unverified.

## 2. Other coding agents tested

| App (version) | What was found | Input / security checks |
|---|---|---|
| **Command Code CLI** (1.100.3, `dist/cli.mjs`) | `recordCliFingerprint()` → `gatherRawSignals()` → `buildMachineFingerprint()`: `thumbmark` = salted SHA-256 of `machineId\|MACs\|hostname\|cpuModel`; `components` include salted hashes of `machineId` (read via `reg query HKLM\SOFTWARE\Microsoft\Cryptography /v MachineGuid`), MAC addresses, OS user, hostname, `git config user.email`, plus platform, arch, OS release, CPU model/count, RAM, container flag and timezone. Sent by POST to its API with Bearer token when logged in and telemetry enabled; delivery was not tested at runtime. (The `^0.2.8` string in the tree belongs to a clipboard dependency; the CLI package is 1.100.3.) | No TPM, BitLocker, Defender, input or hooks |
| **DeepSeek Harness** (asar 233 MB) | OpenTelemetry + product analytics: events carry `device_id` (local device-grant id, not MachineGuid), `user_id`, `app_version`, host snapshot (`os_version_full`, `os_build`, `os_arch`, `cpu_physical_core_count`). `auth_exchange` sends `device_id`, `device_model` (`platform-arch`) and `os_version`. The `@opentelemetry/resources` `getMachineId-win.js` (reads MachineGuid via `reg.exe`) is bundled; the app's own code does not reference `hostDetector`; whether the OpenTelemetry SDK's default resource detection enables it is unresolved. The string `manage-bde` appears only inside a command list. | No TPM/Defender/input/hook code found |
| **Antigravity** (IDE + hub) | IDE `main.js` contains VS Code-style helpers: one hashes network/MAC addresses and one reads the SQM registry id (`Software\Microsoft\SQMClient`); a combined identifier was not established. `app.asar` (8 MB) uses `rawKeyDown`/`keyDown` only in browser-stream / computer-actuator code (CDP input injection into the browser it controls). `agy.exe` contains the strings `MachineGuid` and `Cryptography` (×2), `ProxyEnable` (×4), and a user32 import-name list including `GetAsyncKeyState`/`SetWindowsHookEx`; no usage context was established (two API names alone show no capture). | No TPM, BitLocker or Defender strings |
| **Codex** (Store 26.1218.6710.0, asar 28 MB) | No MachineGuid, SQM, Win32_BIOS, TPM, BitLocker, Defender or GetAsyncKeyState matches. The word "fingerprint" appears in error grouping and biometrics/PDF contexts; automation code uses an installation ID. No hardware tracking was established; native components were outside this comparison. | None found |
| **Qwen Code** (0.27.0) | Bundles `_QwenLogger`: usage statistics go to `gb4w8c3ygj-default-sea.rum.aliyuncs.com` (Alibaba Cloud RUM) with a persistent installation ID read from `~/.qwen/installation_id`, a session id and `user-<installationId>`; enabled by default (`privacy.usageStatisticsEnabled ?? true`), overridden by `QWEN_USAGE_STATISTICS_ENABLED`. Public tests also saw model, provider base URL, kernel version and auth type; no prompts/code. OTel machine-id helper bundled. `telemetry.enabled=false` alone does not stop it. | No TPM, BitLocker, Defender, input or hooks |
| **Pi** (1.5.0) | `enableInstallTelemetry` defaults true: install/update GET to `https://pi.dev/api/report-install` includes the version in the query and a User-Agent with platform, runtime and CPU architecture; `PI_TELEMETRY` overrides the setting, `PI_OFFLINE` skips the request; `enableAnalytics` default false. `deviceId` is a random UUID in `~/.pi/agent/settings.json`, created only when a provider sign-in needs it (sent to OpenAI ChatGPT sign-in as agent host id; stripped from bug reports). No hardware ids. | No TPM, BitLocker, Defender, input or hooks |
| **Claude Code** (native `claude.exe` of the extension) | One `MachineGuid` string; API error codes including `device_check_unavailable`; no local device-check implementation observed. A public disclosure (not verified in this scan) lists device/account/session IDs, workspace/git metadata and CPU/RAM telemetry. | No TPM/BitLocker/Defender strings |
| Other apps | opencode bundles the OpenTelemetry `getMachineId-win.js`; Anytype and Western Digital Discovery bundle `systeminformation` (`osinfo.js` reads MachineGuid and `Win32_ComputerSystemProduct`); VS Code `node_modules.asar` has a proxy resolver reading `ProxyEnable`; Claude `ion-dist.asar` contains `ProxyEnable`. | Library-level only |

### Editorial capability ranking (opinion, not a finding of wrongdoing)

The order below is an **editorial opinion**, not a measurement, a legal conclusion, or an
allegation of intent or wrongdoing. It weights, as of 2026-12-28: breadth and sensitivity of data
a package is *capable* of reading (static code/strings), whether it uses stable device identifiers,
whether it is hidden/remote-gated, and what is sent. Different criteria would give a different
order; it covers only the versions above and is not exhaustive. Each claim and its limit is in the
table above; items marked "public disclosure" were not independently confirmed here.

Claude Desktop / Umber Finch > Command Code CLI > Antigravity > Claude Code (per public
disclosure, not independently verified here) > Qwen Code > DeepSeek Harness > Pi > Codex.

The facts are the observations in sections 1–3 (strings, code paths, versions, dates); the ranking
is fair comment/opinion based on those facts and the stated criteria. Neither ranking establishes
which product collects the most information: the evidence mixes an offline execution, public
captures, function definitions, static names and one archive with no hits, with unequal coverage.
If you believe a statement is inaccurate, open an issue; verified corrections will be made and
recorded in git history.

### VS Code extensions (installed versions, 2026-12-28)

Findings from the extension bundles themselves (agents that ship a CLI binary also carry the
binary findings above). Codex had no VS Code extension installed; only its Store app was
inspected. Editorial order, most to least capability observed:

1. **Cline** (`saoudrizwan.claude-dev` 4.1.30): bundles `node-machine-id` (`REG.exe QUERY ...
   Cryptography /v MachineGuid`, `/etc/machine-id` fallback) as `machineId`; PostHog client with
   `host: https://data.cline.bot` in extension and webview; telemetry on by default per public
   docs; Sentry present.
2. **Command Code** (`commandcode.commandcode-vscode` 0.2.7): `dist/extension.js` contains the same
   `buildMachineFingerprint` / `recordCliFingerprint` as the CLI (salted hashes of MachineGuid,
   MACs, OS user, hostname, git email, plus platform/CPU/RAM/timezone) and `commandcode.ai`
   endpoints; activation of that code from the extension was not established.
3. **Kilo Code** (`kilocode.kilo-code` 7.11.3): extension sets `KILO_TELEMETRY_HOST_DISABLED` from
   VS Code's `isTelemetryEnabled`; endpoints include `api.kilo.ai`, `app.kilo.ai` and
   `ingest.kilosessions.ai`; no MachineGuid read found in the extension bundle; the bundled
   `bin/kilo.exe` has a `machineId` field.
4. **Claude Code** (`anthropic.claude-code` 2.1.358): the extension uses VS Code's
   `env.machineId` for experiment gates and has no device SDK; telemetry lives in the native
   `claude.exe` (row above).
5. **Antigravity** (`google.google-antigravity` 1.14.0): no MachineGuid/SQM/WMI markers in its
   entry bundle; the bundle is a bridge with Codeium/Jetski protobuf code.

This order is opinion based on the same criteria as above; facts are the code references in this
section.

### Input events and keyboard hooks (as of 2026-12-28)

- **Umber Finch (Claude Desktop)**: in the local 19.56994.1.0 chunk, `d176` counts four event
  buckets during a 5-second window (`rawKeyDown`; `keyDown`+`mouseDown` combined; `mouseMove`;
  `mouseWheel`) and `d177` puts the combined key-down/mouse-down count into three time buckets.
  The public 20.3155.1 wrapper likewise increments `d177` on mouse-down events; per-second
  key-down counts are not supported. Counts only — no characters or coordinates; the fields go
  inside the server-gated report.
- **Antigravity**: `rawKeyDown`/`keyDown` appear only in browser-stream / computer-actuator code,
  where the extension dispatches CDP input events to the browser it controls — not system-wide
  input capture.
- **Antigravity hub (`agy.exe`)**: strings `GetAsyncKeyState` and `SetWindowsHookEx` appear in a
  user32 import-name list; no call sites were established.
- **No other tested package** (Command Code CLI/extension, Cline, Kilo Code, DeepSeek Harness,
  Qwen Code, Pi, Codex, Claude Code, opencode, Anytype, Western Digital Discovery, VS Code)
  contained input-event counting, `GetAsyncKeyState` calls or keyboard-hook code in the scanned
  files.
- **Limits**: on Windows any program running in the user's session can poll `GetAsyncKeyState` or
  install a low-level keyboard hook without administrator rights, so static strings cannot prove
  absence. Detecting that at runtime needs input/process telemetry (auditd on Linux; elevated
  sensors on Windows).

## 3. What the generic markers mean

| Marker | What it does | Typical permission | Data |
|---|---|---|---|
| MachineGuid | Reads `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | Standard user | Stable Windows install id |
| SQMClient | Reads `HKLM\SOFTWARE\Microsoft\SQMClient\MachineId`; VS Code-style `machineId` combines it with MACs | Standard user | Stable Windows telemetry id |
| Win32_ComputerSystemProduct / Win32_BIOS | WMI: UUID, serial, vendor, BIOS | Standard user | Hardware id |
| Tbsi_ / Get-Tpm | TPM API / PowerShell cmdlet | Standard user for some calls; some operations need owner/admin | TPM state/keys |
| GetAsyncKeyState | Polls key state in the session | Standard user, same session | Keys/buttons while running |
| SetWindowsHookEx | Installs a global keyboard/mouse hook | Standard user, same session | Keystrokes if used |
| rawKeyDown (Antigravity) | CDP input events to its controlled browser | Standard user | Not system-wide input |
| ProxyEnable | Reads `HKCU\...\Internet Settings` | Standard user | Proxy configuration |
| Win32_EncryptableVolume / manage-bde | BitLocker status | Usually administrator | Encryption status only |
| Get-MpComputerStatus / Get-MpPreference | Defender status/config | Status as user; exclusions often need admin | Defender state |
| Win32_DeviceGuard | VBS/HVCI state | Limited | Security state |
| CheckRemoteDebuggerPresent / IsDebuggerPresent | Anti-debugging check | Standard user | Debugger presence |

In the tested packages, **no** app other than Umber Finch showed BitLocker/Defender/TPM checks,
keyboard hooks or input counting.

## 4. Limits

- Static string matches can be dead code, library defaults or unrelated text. Positive markers show
  capability, not use or intent; negative results do not prove absence. A hit is a literal match:
  review the caller before calling it capability (the scanner skips `.md`/`.txt`/`.rst` docs and
  its own file).
- Server-gated features may never run and would not appear in packages or logs.
- Reading registry/TPM at runtime requires admin-level sensors; Sysmon does not log registry reads.
- The Linux watcher matches command lines, so its alerts say "command line references" rather than
  "read"; `echo /etc/machine-id` is ignored, real readers and non-help tool runs are flagged. It
  can miss short-lived or in-process operations, and alert emails include a **sanitized, truncated
  command line** (secret-like values are redacted).
- Permission notes are typical defaults and can vary with configuration.

## 5. Sources

- LiteLoaderCC technical report: https://github.com/LiteLoaderCC/claude-risk-control-report/blob/main/README.en.md
- LiteLoaderCC evidence files (20.3155.1 wrapper, 20.3155.2 removal record): https://github.com/LiteLoaderCC/claude-risk-control-report/tree/main/evidence/umber-finch
- Separate macOS inspection (same 254,789-byte file in 19.56994.1): https://kingy.ai/blog/claude-desktop-umber-finch-mac/
- BleepingComputer, "Anthropic removes Claude app system scanner after backlash", 2026-12-28:
  https://www.bleepingcomputer.com/news/security/anthropic-removes-claude-app-system-scanner-after-backlash
- Tom's Hardware, "Anthropic disables hidden Claude Desktop device-inspection test following 'spyware' accusations", 2026-12-28
- Anthropic issue thread: https://github.com/anthropics/claude-code/issues/121066
- Addy Osmani (Anthropic) on X, 2026-12-27: https://x.com/addyosmani/status/2137276318526148657
- Qwen Code terms/privacy: https://qwenlm.github.io/qwen-code-docs/en/users/support/tos-privacy
- AgenticBench, Qwen Code installation ID tests: https://agenticbench.org/qwen-code-usage-statistics.html
- Qwen Code issue 15478 (usage statistics default): https://github.com/QwenLM/qwen-code/issues/15478
- Pi privacy policy: https://pi.dev/privacy
- Pi settings docs: https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/settings.md
- Pi telemetry audit: https://github.com/millZach/ai-agent-telemetry-audit/blob/main/audits/pi.md
- Cline telemetry docs: https://docs.cline.bot/enterprise-solutions/monitoring/telemetry
- Microsoft Win32 docs: SetWindowsHookEx (https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexa), GetAsyncKeyState (https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getasynckeystate)
