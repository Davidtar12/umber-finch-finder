"""Read-only scan of installed apps for device-inspection and fingerprinting capability.

Looks inside app.asar archives of Electron/Store apps, known agent binaries and command-code JS
for known inspection modules (umber-finch, umberFinch, device_check_token) and generic
device-fingerprinting markers (MachineGuid, SQMClient, WMI hardware classes, TPM, global keyboard
APIs, proxy reads, BitLocker/Defender queries).

  python app_inspector.py                 summary of what was found
  python app_inspector.py --detail        add a short snippet per finding
  python app_inspector.py --json          machine-readable output (snippets only with --detail)
  python app_inspector.py --share         shareable: basenames only, no paths and no snippets
  python app_inspector.py --self-test     checks the scanner on synthetic files
  python app_inspector.py FILE_OR_DIR...  scan only those paths

Exit code: 0 = no high-confidence marker; 1 = high-confidence marker found.
It never runs what it finds, never uploads anything, and only reads local files.
"""
import argparse
import glob
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CHUNK = 64 * 1024 * 1024
CLAUDE_WORKER_START = re.compile(
    r"(?P<timestamp>[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})"
    r" \[info\][ \t]+\[umber-finch\] worker forked[ \t]*"
)


def claude_history(folder, version=None):
    """Inspect a user-selected data folder and return descriptions only."""
    folder = Path(folder)
    result = {"version": version or "unknown",
              "version_source": "user supplied" if version else "not established",
              "records": [], "worker_starts": [], "logs_read": 0, "unavailable": []}
    try:
        entries = list(folder.iterdir())
    except OSError:
        result["unavailable"].append("data folder")
        return result
    for name in ("umber-finch.json", "umber-finch-2.json", "umber-finch-3.json"):
        path = folder / name
        try:
            with path.open(encoding="utf-8") as stream:
                record = json.load(stream)
            status = "valid JSON" if isinstance(record, dict) else "unrecognized format"
        except FileNotFoundError:
            status = "not found"
        except (ValueError, RecursionError):
            status = "malformed"
        except OSError:
            status = "unreadable"
        result["records"].append({"name": name, "status": status,
                                  "meaning": "unresolved for this build"})
    logs = [entry for entry in entries if entry.suffix.lower() == ".log"]
    try:
        logs.extend(entry for entry in (folder / "logs").iterdir()
                    if entry.suffix.lower() == ".log")
    except FileNotFoundError:
        pass
    except OSError:
        result["unavailable"].append("logs directory")
    for path in sorted(logs):
        entries = []
        try:
            with path.open(encoding="utf-8", errors="replace") as stream:
                for line in stream:
                    event = CLAUDE_WORKER_START.fullmatch(line.rstrip("\r\n"))
                    if event:
                        entries.append(event["timestamp"])
        except OSError:
            result["unavailable"].append("log file")
            continue
        result["worker_starts"].extend(entries)
        result["logs_read"] += 1
    if not result["logs_read"]:
        result["unavailable"].append("readable logs")
    return result


def artifact_evidence(path, version, revision, *, share=False):
    """Identify a selected artifact and locate literal marker matches."""
    digest = hashlib.sha256()
    matches = []
    needles = [(name, encoding, name.encode(encoding)) for name, _, _ in MARKERS
               for encoding in ("ascii", "utf-16-le")]
    overlap = max(len(needle) for _, _, needle in needles) - 1
    with Path(path).open("rb") as stream:
        carry = b""
        position = 0
        while block := stream.read(1024 * 1024):
            digest.update(block)
            window = carry + block
            base = position - len(carry)
            for marker, encoding, needle in needles:
                offset = window.find(needle)
                while offset >= 0:
                    if offset + len(needle) > len(carry):
                        matches.append({"marker": marker, "encoding": encoding,
                                        "offset": base + offset})
                    offset = window.find(needle, offset + 1)
            position += len(block)
            carry = window[-overlap:]
    script_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    return {"file": None if share else Path(path).name, "sha256": digest.hexdigest(),
            "platform": platform.platform(), "version": version or "unknown",
            "version_source": "user supplied" if version else "not established",
            "tool_revision": revision or "not supplied", "tool_sha256": script_hash,
            "matches": matches}

# (text, explanation, high_confidence)
MARKERS = (
    ("umber-finch", "Umber Finch device-inspection module (Claude Desktop)", True),
    ("umberFinch", "Umber Finch logic/functions (umberFinch*)", True),
    ("device_check_token", "Server-issued device check token (Anthropic)", True),
    ("MachineGuid", "Reads the Windows unique device id (MachineGuid)", False),
    ("SQMClient", "Reads the Windows SQM telemetry id", False),
    ("Win32_ComputerSystemProduct", "Reads the hardware UUID/serial via WMI", False),
    ("Win32_BIOS", "Reads BIOS data via WMI", False),
    ("Tbsi_", "Direct access to the TPM (TBS)", False),
    ("Get-Tpm", "Queries the TPM from PowerShell", False),
    ("GetAsyncKeyState", "Can poll keyboard state", False),
    ("SetWindowsHookEx", "Can install a global keyboard/mouse hook", False),
    ("CheckRemoteDebuggerPresent", "Checks for a debugger (anti-analysis)", False),
    ("IsDebuggerPresent", "Checks for a debugger (anti-analysis)", False),
    ("ProxyEnable", "Reads system proxy configuration", False),
    ("Win32_EncryptableVolume", "Queries BitLocker status via WMI", False),
    ("manage-bde", "Queries/uses BitLocker (manage-bde)", False),
    ("Get-MpComputerStatus", "Queries Microsoft Defender status", False),
    ("Get-MpPreference", "Queries Microsoft Defender configuration", False),
    ("Win32_DeviceGuard", "Queries VBS/HVCI virtualization-based security", False),
)


def _snippet(window, index, length, encoding):
    start = max(0, index - 40)
    end = min(len(window), index + length + 60)
    raw = window[start:end]
    text = raw.decode("utf-16-le" if encoding == "utf-16-le" else "utf-8", "replace")
    clean = "".join(c if (c.isprintable() and ord(c) < 0x3000) else " " for c in text)
    return " ".join(clean.split())[:140]


def scan_file(path, texts, chunk=CHUNK):
    """Return {marker: {'ascii': n, 'utf-16-le': n, 'snippet': str}} counting across chunk borders."""
    out = {}
    needles = [(t, e, t.encode(e)) for t in texts for e in ("ascii", "utf-16-le")]
    longest = max(len(p) for _, _, p in needles)
    with open(path, "rb") as f:
        carry = b""
        while True:
            block = f.read(chunk)
            if not block:
                break
            window = carry + block
            base = len(carry)
            for text, encoding, pattern in needles:
                i = window.find(pattern)
                while i != -1:
                    if i + len(pattern) > base:  # do not recount matches from the previous chunk
                        rec = out.setdefault(text, {})
                        rec[encoding] = rec.get(encoding, 0) + 1
                        if "snippet" not in rec:
                            rec["snippet"] = _snippet(window, i, len(pattern), encoding)
                    i = window.find(pattern, i + 1)
            carry = window[-(longest - 1):] if len(window) >= longest - 1 else window
    return out


def _asar_under(root, max_depth):
    found = []
    root = Path(root)
    if not root.exists():
        return found

    def walk(d, depth):
        try:
            with os.scandir(d) as it:
                for entry in it:
                    try:
                        if entry.is_dir() and depth < max_depth:
                            walk(Path(entry.path), depth + 1)
                        elif entry.is_file() and entry.name.lower().endswith(".asar"):
                            found.append(Path(entry.path))
                    except OSError:
                        pass
        except OSError:
            pass

    walk(root, 0)
    return found


def _native_under(root):
    """Find packaged native files without traversing links or Windows reparse points."""
    def plain_path(path, is_type):
        try:
            info = path.lstat()
        except OSError:
            return False
        return is_type(info.st_mode) and not (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        )

    if not plain_path(root, stat.S_ISDIR):
        return []
    found = []
    for directory, subdirs, files in os.walk(root, followlinks=False):
        folder = Path(directory)
        subdirs[:] = [name for name in subdirs if plain_path(folder / name, stat.S_ISDIR)]
        for name in files:
            path = folder / name
            if path.suffix.lower() in (".exe", ".dll", ".node") and plain_path(path, stat.S_ISREG):
                found.append(path)
    return found


def _store_targets():
    if sys.platform != "win32":
        return []
    ps = ("Get-AppxPackage -ErrorAction SilentlyContinue | ForEach-Object { "
          "$app = Join-Path $_.InstallLocation 'app'; "
          "if ($_.Name -eq 'OpenAI.Codex') { $_.Name + '|' + $app }; "
          "$r = Join-Path $app 'resources'; "
          "if (Test-Path -LiteralPath $r) { "
          "Get-ChildItem -LiteralPath $r -Filter '*.asar' -File -ErrorAction SilentlyContinue | "
          "ForEach-Object FullName } }")
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, timeout=60)
    except Exception:
        return []
    found = []
    for line in r.stdout.splitlines():
        name, separator, app = line.strip().partition("|")
        if separator and name.lower() == "openai.codex":
            root = Path(app)
            if root.is_absolute() and root.name.lower() == "app":
                found += _native_under(root)
        elif not separator and name.lower().endswith(".asar"):
            found.append(Path(name))
    return found


def _js_under(root, max_depth, max_size=8 * 1024 * 1024):
    out = []
    root = Path(root)
    if not root.exists():
        return out

    def walk(d, depth):
        try:
            with os.scandir(d) as it:
                for entry in it:
                    try:
                        if entry.is_dir():
                            if entry.name != "node_modules" and depth < max_depth:
                                walk(Path(entry.path), depth + 1)
                        elif entry.is_file() and entry.name.lower().endswith((".js", ".mjs", ".cjs")) \
                                and entry.stat().st_size <= max_size:
                            out.append(Path(entry.path))
                    except OSError:
                        pass
        except OSError:
            pass

    walk(root, 0)
    return out


def _vscode_agent_extensions(home):
    ext = home / ".vscode" / "extensions"
    out = []
    for pattern in ("anthropic.claude-code-*", "saoudrizwan.claude-dev-*", "kilocode.kilo-code-*",
                    "commandcode.commandcode-vscode-*", "google.google-antigravity-*",
                    "openai.*", "*codex*"):
        for d in ext.glob(pattern):
            try:
                pj = json.loads((d / "package.json").read_text(encoding="utf-8"))
                candidates = []
                if pj.get("main"):
                    candidates.append(d / pj["main"])
                candidates += list(d.glob("*.js"))  # companion bundles at the extension root
                seen = set()
                for p in candidates:
                    p = p.resolve()
                    if p in seen:
                        continue
                    seen.add(p)
                    if p.is_file() and p.stat().st_size <= 40 * 1024 * 1024:
                        out.append(p)
            except (OSError, ValueError):
                pass
    return out


def default_targets():
    found = []
    home = Path.home()
    opencode_bin = home / ".opencode" / "bin" / ("opencode.exe" if sys.platform == "win32" else "opencode")
    if opencode_bin.is_file():
        found.append(opencode_bin)
    if sys.platform == "win32":
        la = Path(os.environ.get("LOCALAPPDATA", ""))
        pf = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        pf86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
        found += _asar_under(la / "Programs", 5)
        found += _asar_under(pf, 4)
        found += _asar_under(pf86, 4)
        found += _store_targets()
        for root in (la / "Programs", pf, pf86):
            found += _native_under(root / "ai.opencode.desktop")
        ext = home / ".vscode" / "extensions"
        for pat in ("anthropic.claude-code-*/resources/native-binary/claude.exe",
                    "kilocode.kilo-code-*/bin/kilo.exe"):
            found += list(ext.glob(pat))
        agy = home / ".gemini" / "bin" / "agy.exe"
        if agy.exists():
            found.append(agy)
        dist = Path(os.environ.get("APPDATA", "")) / "npm" / "node_modules" / "command-code" / "dist"
        if dist.is_dir():
            for p in dist.rglob("*"):
                try:
                    if p.is_file() and p.suffix.lower() in (".js", ".mjs", ".cjs") and p.stat().st_size <= 8 * 1024 * 1024:
                        found.append(p)
                except OSError:
                    pass
        qwen_lib = la / "qwen-code" / "qwen-code" / "lib"
        found += _js_under(qwen_lib, 2)
        pi_releases = home / ".pi" / "agent" / "install" / "releases"
        for pi_dist in pi_releases.glob("*/node_modules/@earendil-works/pi-coding-agent/dist"):
            found += _js_under(pi_dist, 3)
        found += _vscode_agent_extensions(home)
    elif sys.platform == "darwin":
        for root in (Path("/Applications"), home / "Applications"):
            if root.exists():
                found += list(root.glob("*/Contents/Resources/*.asar"))
    else:
        for pat in ("/opt/*/resources/*.asar", "/opt/*/*/resources/*.asar",
                    str(home / ".local/share/*/resources/*.asar"),
                    str(home / ".config/*/resources/*.asar")):
            found += [Path(p) for p in glob.glob(pat)]
        for name in ("claude", "codex", "agy", "cline", "commandcode", "qwen", "pi", "opencode", "opencode-cli"):
            for base in (home / ".local/bin", home / ".local/share", home / ".npm-global/bin", Path("/usr/local/bin")):
                p = base / name
                try:
                    if p.exists():
                        found.append(p)
                except OSError:
                    pass
    return _unique(found)


def paths_from_args(items, *, share=False):
    found = []
    for item in items:
        p = Path(item)
        if p.is_dir():
            found += [x for x in p.rglob("*") if x.is_file()]
        elif p.is_file():
            found.append(p)
        else:
            message = "warning: input not found" if share else f"warning: not found: {p}"
            print(message, file=sys.stderr)
    return _unique(found)


def _unique(found):
    seen, unique = set(), []
    for p in found:
        key = str(p).lower()
        if key not in seen:
            seen.add(key)
            unique.append(p)
    return unique


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "a.bin").write_bytes(b"hola umber-finch y device_check_token fin")
        (d / "b.bin").write_bytes("Get-Tpm".encode("utf-16-le") + b"xxx")
        (d / "c.bin").write_bytes(b"....MachineGuid....")
        (d / "d.bin").write_bytes(os.urandom(200))
        texts = ["umber-finch", "device_check_token", "Get-Tpm", "MachineGuid", "Win32_BIOS"]
        r = scan_file(d / "a.bin", texts)
        assert r["umber-finch"]["ascii"] == 1 and r["device_check_token"]["ascii"] == 1
        assert "umber-finch" in r["umber-finch"]["snippet"]
        assert scan_file(d / "b.bin", texts)["Get-Tpm"]["utf-16-le"] == 1
        assert scan_file(d / "c.bin", texts)["MachineGuid"]["ascii"] == 1
        assert scan_file(d / "d.bin", texts) == {}
        (d / "e.bin").write_bytes(b"x" * 20 + b"umber-finch" + b"y" * 20)
        assert scan_file(d / "e.bin", texts, chunk=8)["umber-finch"]["ascii"] == 1
    print("PASS app_inspector (ascii, utf-16, snippet, split chunks, no false positive)")
    return 0


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    if any(arg.partition("=")[0] in ("--claude-history", "--evidence") for arg in args):
        parser = argparse.ArgumentParser(
            description="Inspect a selected local artifact or Claude data folder", allow_abbrev=False
        )
        modes = parser.add_mutually_exclusive_group(required=True)
        modes.add_argument("--claude-history", metavar="FOLDER")
        modes.add_argument("--evidence", metavar="FILE")
        parser.add_argument("--app", help="optional app archive for the history check")
        parser.add_argument("--version", help="numeric version such as 20.3155.1")
        parser.add_argument("--revision", help="full or abbreviated Git commit hash")
        parser.add_argument("--json", action="store_true")
        parser.add_argument("--share", action="store_true")
        selected, extra_args = parser.parse_known_args(args)
        if extra_args:
            parser.error("unexpected arguments" if selected.share
                         else f"unrecognized arguments: {' '.join(extra_args)}")
        if selected.version is not None and not re.fullmatch(
                r"[0-9]{1,10}(?:\.[0-9]{1,10}){1,3}", selected.version):
            parser.error("--version requires a numeric version such as 20.3155.1")
        if selected.revision is not None and not re.fullmatch(r"[0-9a-fA-F]{7,64}", selected.revision):
            parser.error("--revision requires a full or abbreviated Git commit hash")
        if selected.claude_history is not None:
            if not selected.claude_history:
                parser.error("--claude-history requires a nonempty folder path")
            if selected.revision:
                parser.error("--revision requires --evidence")
            result = claude_history(selected.claude_history, selected.version)
            if selected.app:
                try:
                    result["package_marker"] = bool(scan_file(Path(selected.app), ["umber-finch"]))
                except OSError:
                    result["package_marker"] = None
                    result["unavailable"].append("app archive")
            if selected.json:
                print(json.dumps(result, indent=2))
            else:
                print(f"Build: {result['version']} ({result['version_source']})")
                for record in result["records"]:
                    print(f"{record['name']}: {record['status']} (meaning unresolved for this build)")
                if result.get("package_marker"):
                    print("The selected archive contains an Umber Finch marker.")
                elif result.get("package_marker") is False:
                    print("No Umber Finch marker found in the selected archive.")
                print(f"Umber Finch worker-start log entries: {len(result['worker_starts'])}")
                for timestamp in result["worker_starts"]:
                    print(f"  {timestamp}")
                print(f"Log files read: {result['logs_read']}")
                for item in result["unavailable"]:
                    print(f"Unavailable: {item}")
            incomplete = any(record["status"] in ("unreadable", "malformed", "unrecognized format")
                             for record in result["records"])
            return 2 if incomplete or result["unavailable"] else 0
        if selected.app:
            parser.error("--app requires --claude-history")
        try:
            result = artifact_evidence(
                selected.evidence, selected.version, selected.revision, share=selected.share
            )
        except OSError:
            print("Cannot read selected artifact", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0
    if "--self-test" in args:
        return self_test()
    detail = "--detail" in args
    as_json = "--json" in args
    share = "--share" in args
    extra = [a for a in args if not a.startswith("--")]
    files = paths_from_args(extra, share=share) if extra else default_targets()
    # A literal hit means a string matched. Skip documentation files and this script itself,
    # which contain the marker names by definition.
    skip_self = Path(__file__).resolve()
    kept = []
    for p in files:
        try:
            if p.resolve() == skip_self or p.suffix.lower() in (".md", ".rst", ".txt", ".adoc"):
                continue
        except OSError:
            continue
        kept.append(p)
    files = kept
    texts = [m[0] for m in MARKERS]
    high = {m[0] for m in MARKERS if m[2]}
    desc = {m[0]: m[1] for m in MARKERS}
    started = time.time()
    total = 0
    results = []
    unreadable = 0
    for p in files:
        try:
            total += p.stat().st_size
            found = scan_file(p, texts)
        except OSError:
            unreadable += 1
            continue
        for marker, rec in found.items():
            results.append({
                "high": marker in high, "file": (p.name if share else str(p)), "marker": marker,
                "ascii": rec.get("ascii", 0), "utf16": rec.get("utf-16-le", 0),
                # Snippets are opt-in; --share emits basenames only and no snippets.
                "snippet": rec.get("snippet", "") if (detail and not share) else "",
            })
    elapsed = time.time() - started
    if as_json:
        print(json.dumps({
            "files_scanned": len(files), "bytes": total, "seconds": round(elapsed, 1),
            "unreadable": unreadable, "findings": results,
        }, indent=2))
        return 1 if any(r["high"] for r in results) else 0
    high_rows = [r for r in results if r["high"]]
    generic_rows = [r for r in results if not r["high"]]
    print(f"Scanned {len(files)} files ({total / 1e9:.2f} GB) in {elapsed:.1f} s; "
          f"{len(high_rows)} high-confidence, {len(generic_rows)} generic; {unreadable} unreadable")
    if high_rows:
        print("\nHIGH CONFIDENCE (known inspection modules):")
        for r in sorted(high_rows, key=lambda x: (x["file"], x["marker"])):
            print(f"  {r['marker']:20} x{r['ascii'] + r['utf16']:<5} {r['file']}")
            print(f"      {desc[r['marker']]}")
            if detail:
                print(f"      ...{r['snippet']}...")
    if generic_rows:
        print("\nGENERIC fingerprinting capability (review; not proof by itself):")
        for r in sorted(generic_rows, key=lambda x: (x["marker"], x["file"])):
            print(f"  {r['marker']:28} x{r['ascii'] + r['utf16']:<5} {r['file']}")
            if detail:
                print(f"      {desc[r['marker']]} | ...{r['snippet']}...")
        if not detail:
            for marker in sorted({r["marker"] for r in generic_rows}):
                print(f"  - {marker}: {desc[marker]}")
    return 1 if high_rows else 0


if __name__ == "__main__":
    sys.exit(main())
