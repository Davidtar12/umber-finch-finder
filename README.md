# Umber Finch Finder

Read-only checks for **what AI coding agents and desktop AI apps can inspect or send about your
machine**.

This repository grew out of an independent investigation (December 2026) into device-inspection
code found in Claude Desktop under the name *Umber Finch* and whether other coding agents
contain similar code. The repository contains the inspection tools and a summary of our findings.

> Independent project. Not affiliated with, endorsed by, or sponsored by Anthropic, OpenAI,
> Google, Microsoft, DeepSeek, Command Code or any other vendor. "Umber Finch" is used only to
> identify the component found in the inspected package.
> Read [DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE) before using or citing anything here.

## Contents

| Path | What it is |
|---|---|
| `tools/app_inspector.py` | Scans installed Electron apps (`app.asar`, Store packages), agent binaries, VS Code agent extensions and Command Code, OpenCode, Qwen Code and Pi packages for known inspection modules (`umber-finch`, `umberFinch`, `device_check_token`) and generic device-fingerprinting capabilities (`MachineGuid`, `SQMClient`, WMI hardware classes, TPM, global keyboard APIs, `ProxyEnable`, BitLocker/Defender queries...). Read-only. Finds targets on Windows; pass any file or folder on any OS. |
| `tools/agent_watch.py` | Linux cron watcher: detects when Claude Code, Codex, Antigravity, Cline, Command Code, OpenCode, Qwen Code or Pi (or their child processes) have command lines that reference `/etc/machine-id`, DMI/BIOS, TPM, boot id, MAC/ARP or disk serials (readers such as `cat`, `grep`, interpreters; a bare `echo` is ignored), or run inspection tools such as `dmidecode`, `lshw`, `tpm2_*`, `xev` (help/version flags ignored). Explains each finding and emails an alert. |
| `docs/FINDINGS.md` | Findings summary (2026-12-28): the Umber Finch protocol and fields, what we found in the other agents, marker reference, limits. No personal data. |

## Quick start

For a local history check, select a Claude data folder explicitly. The output reports
record availability and dated worker-start entries in the supported Claude log format.
It displays timestamps and statuses without printing the original lines or record contents.
The report leaves the meaning of saved records unresolved. A folder can contain a `logs`
subfolder. A report covers only the files read.

```bash
python tools/app_inspector.py --claude-history /path/to/Claude-data --share --json
```

Add `--app /path/to/app.asar` to check a selected archive for the Umber Finch marker.
Use `--version` to label a known build. The history check returns status 2 if the selected
inputs could not be fully inspected, including when there are no readable logs.

The local history check was inspired by [LayoutXML's Umber Finch Check](https://github.com/LayoutXML/Umber-Finch-check).

To make an artifact scan reproducible, provide a file and, if known, its version and this
tool's revision. The report contains its SHA-256, byte offsets of marker matches, platform,
and the scanner's SHA-256. Version and revision are supplied by the user, not verified by
the scanner. Use a numeric version and a Git commit hash. Add `--share` to omit the file name.

```bash
python tools/app_inspector.py --evidence /path/to/app.asar --version 20.3155.1 --revision 5f9e30a --share
```

Our version-by-version evidence format draws on [LiteLoaderCC's Claude research](https://github.com/LiteLoaderCC/claude-risk-control-report).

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

## Capability ranking (editorial opinion)

I ranked the Windows packages by the range of device data in the code I could trace.
I gave more weight to code that builds a report or prepares a request than to bundled
helpers or isolated strings. The order says nothing about how often these features run
or how much data leaves a machine. [Versions, evidence and limits](docs/FINDINGS.md)

| Rank | App | What I found in the inspected files |
|---:|---|---|
| 1 | Claude Desktop | Umber Finch code checks hardware and security settings and counts input events in the app over five seconds. The counters omit typed characters. |
| 2 | Command Code CLI | Combines machine, network and user identifiers into a fingerprint and prepares an authenticated request when telemetry is enabled. |
| 3 | Antigravity | Helpers read a Windows SQM ID and hash network addresses. I couldn't establish whether they feed a single identifier. |
| 4 | DeepSeek Harness | Event fields include a device grant ID, OS build, architecture and CPU core count. |
| 5 | Qwen Code | Usage reporting code prepares requests with a persistent installation ID and a session ID. |
| 6 | **OpenCode Desktop** | The bundled CLI contains a Windows registry query for `MachineGuid` and the path `/etc/machine-id`. The app bundles an OpenTelemetry machine-ID helper. |
| 7 | Pi | Install reporting code includes the app version, OS, runtime and CPU architecture. Sign-in code uses a separate device ID. |
| 8 | **Codex** | Automation code uses an installation ID. Among 104 native files, only `chrome.dll` matched `MachineGuid`, `Win32_BIOS` and `Tbsi_`. I couldn't trace those strings to an app-level device report. |
| 9 | Claude Code (native CLI) | The executable contains a `MachineGuid` string. I couldn't establish how it uses it. |

The Windows scanner checks packaged `.exe`, `.dll` and `.node` files alongside the app
archives for Codex Store and OpenCode Desktop. [Native file results](docs/FINDINGS.md#native-files-in-the-windows-packages)
include the keyboard API matches. [VS Code extensions](docs/FINDINGS.md#vs-code-extensions-installed-versions-2026-12-28)
were inspected separately.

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
wrong or outdated. Use it only on machines you own or are authorized to test. There are no exploits, bypasses or anti-detection instructions here. See
[DISCLAIMER.md](DISCLAIMER.md) and [LICENSE](LICENSE) (MIT, no warranty). Corrections are welcome
via issues.
