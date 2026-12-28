# Umber Finch Finder

Read-only checks for **what AI coding agents and desktop AI apps can inspect or send about your
machine**.

This repository grew out of an independent investigation (December 2026) into device-inspection
code shipped in Claude Desktop — called *Umber Finch* in public reporting and teardowns — and
whether other coding agents do similar things. It contains the detection tools and a sanitized
summary of the findings.

> Independent project. Not affiliated with, endorsed by, or sponsored by Anthropic, OpenAI,
> Google, Microsoft, DeepSeek, Command Code or any other vendor. "Umber Finch" is used only to
> identify the component that public reporting described; names identify software only.
> Read [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE) before using or citing anything here.

## Contents

| Path | What it is |
|---|---|
| `tools/app_inspector.py` | Scans installed Electron apps (`app.asar`, Store packages), agent binaries, VS Code agent extensions and `command-code`/Qwen Code/Pi packages for known inspection modules (`umber-finch`, `umberFinch`, `device_check_token`) and generic device-fingerprinting capabilities (`MachineGuid`, `SQMClient`, WMI hardware classes, TPM, global keyboard APIs, `ProxyEnable`, BitLocker/Defender queries...). Read-only. Finds targets on Windows; pass any file or folder on any OS. |
| `tools/agent_watch.py` | Linux cron watcher: detects when Claude Code, Codex, Antigravity, Cline, Command Code, Qwen Code or Pi (or their child processes) have command lines that reference `/etc/machine-id`, DMI/BIOS, TPM, boot id, MAC/ARP or disk serials (readers such as `cat`, `grep`, interpreters; a bare `echo` is ignored), or run inspection tools such as `dmidecode`, `lshw`, `tpm2_*`, `xev` (help/version flags ignored). Explains each finding and emails an alert. |
| `docs/FINDINGS.md` | Findings summary (2026-12-28): the Umber Finch protocol and fields, what other tested agents do, what generic markers mean, permissions needed, limits. No personal data. |

## Quick start

```bash
# Static scan of installed apps (read-only)
python tools/app_inspector.py
python tools/app_inspector.py --detail
python tools/app_inspector.py --self-test
python tools/app_inspector.py --json
# shareable output: basenames only, no paths and no snippets
python tools/app_inspector.py --share
# scan specific files or folders on any OS
python tools/app_inspector.py /path/to/resources/app.asar

# Linux: watch coding agents (run every minute from cron)
python3 -I tools/agent_watch.py --show
python3 -I tools/agent_watch.py --dry-run
# optional: include the sanitized command line in alerts
python3 -I tools/agent_watch.py --show-args --dry-run
```

Tests: `python tools/test_app_inspector.py` and `python tools/test_agent_watch.py`.

### Alerts for agent_watch.py

Set SMTP settings as environment variables, or put them in a `KEY=VALUE` file and point
`AGENT_WATCH_ENV` at it:

```
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USER=...
SMTP_PASSWORD=...
MAIL_FROM=alerts@example.com
MAIL_TO=you@example.com
```

Optional: `AGENT_WATCH_STATE` (default `~/.local/state/agent-watch/state.json`). Alerts are
deduplicated per finding for 12 hours; if sending fails, state is not saved so the next run retries.

Cron example:

```
* * * * * /usr/bin/python3 -I /opt/agent-privacy-audit/tools/agent_watch.py >> /var/log/agent-watch.log 2>&1
```

## Reading the results

- **High-confidence markers** (`umber-finch`, `umberFinch`, `device_check_token`) are literal
  string matches. They identify a known module or documentation of it (the scanner skips
  `.md`/`.txt`/`.rst` docs and its own file) — review the caller before calling it capability. A
  hit means the string is present, not that the code ran.
- **Generic markers** are capability indicators, often from libraries (OpenTelemetry,
  `systeminformation`, proxy resolvers). They are not proof of misuse; use `--detail` to see the
  surrounding code and check whether the app's own code calls them.
- Nothing here proves absence of other collection: static scans cannot see server-side activation,
  network payloads, or code running in memory.

## Capability ranking (editorial opinion, 2026-12-28)

Highest capability observed first. This is an editorial opinion based on the criteria below —
not a measurement or a claim of wrongdoing. Full evidence, versions and limits:
[docs/FINDINGS.md](docs/FINDINGS.md).

| Rank | Agent | Why it ranks there (one line) |
|---|---|---|
| 1 | Claude Desktop / Umber Finch | Server-gated encrypted device inspection (public teardowns: up to 136 fields): hardware/IDs, security state, anti-debug, 5-second input-event counts |
| 2 | Command Code CLI | Stable device fingerprint — salted hashes of `MachineGuid`, MACs, OS user, hostname, git email, CPU/RAM/timezone — sent when logged in and telemetry is on |
| 3 | Antigravity | VS Code-style helpers: SQM registry id and a hashed network address (combined identifier not established); computer-use sends CDP input to its controlled browser; binary contains `GetAsyncKeyState`/`SetWindowsHookEx` strings (no usage context found) |
| 4 | Claude Code | Per public disclosure: device/account/session IDs, workspace and git metadata (not independently verified in this scan) |
| 5 | Qwen Code | Persistent installation ID and usage statistics to Alibaba Cloud RUM, on by default |
| 6 | DeepSeek Harness | `device_id` (local device grant), user id, host snapshot; OpenTelemetry `getMachineId` library included but not referenced by app code |
| 7 | Pi | Anonymous install ping: version in the URL, OS/runtime/CPU arch in the User-Agent; `deviceId` only for ChatGPT sign-in; analytics off by default |
| 8 | Codex | No inspection markers found in the Store `app.asar` (the word "fingerprint" only in error grouping/biometrics; an installation ID is used in automation; native components not inspected) |

Criteria: breadth/sensitivity of data a package is *capable* of reading, use of stable identifiers,
hidden or remote-gated activation, and what is sent. Different criteria or versions can reorder
this. Neither ranking establishes which product collects the most information.

**VS Code extensions** (same criteria, extension bundles only): Cline > Command Code > Kilo Code >
Claude Code > Antigravity. Codex had no VS Code extension installed. Details in
[docs/FINDINGS.md](docs/FINDINGS.md).

## Privacy

- **Static scanner (`app_inspector.py`)**: standard library only; reads local files for marker
  strings and never executes them. The only subprocess is a read-only `Get-AppxPackage` PowerShell
  query on Windows. No network, no uploads, no writes outside your temp directory, no persistence.
- **Linux watcher (`agent_watch.py`)**: reads `/proc`, your config and a local state file only.
  Outbound traffic is limited to the **SMTP alert email** you configure (`SMTP_*`, `MAIL_FROM`,
  `MAIL_TO`), and it happens only when a finding is new. Alert bodies contain the agent name, PID,
  executable name and reason **by default**; including the full command line is opt-in
  (`--show-args` or `AGENT_WATCH_ARGS=1`) and is always redacted and truncated — secret-like
  values (tokens, keys, passwords, bearer credentials, sk-* keys) are removed before sending.
  SMTP settings come from environment variables or the file named by `AGENT_WATCH_ENV`. Cron
  registration is something you add yourself; the tool does not self-install.
- **Scanner output**: full paths are shown by default. Use `--share` for a report with basenames
  only and no snippets; in JSON, snippets are opt-in with `--detail` (empty otherwise).
- Nothing else leaves the machine: no analytics, no external endpoints, no third-party packages.

## Legal and ethical use

This is defensive, read-only research published for transparency. It is not legal, security or
compliance advice; findings describe specific versions observed at the dates stated and may be
wrong or outdated. The capability ordering in `docs/FINDINGS.md` is an editorial opinion based on
the stated criteria, not a claim of wrongdoing. Use it only on machines you own or are authorized
to test. There are no exploits, bypasses or anti-detection instructions here. See
[DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE) (MIT, no warranty). Corrections are welcome
via issues.
