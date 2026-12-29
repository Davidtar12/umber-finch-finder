"""Watch coding agents on a Linux host for device-inspection behaviour (Umber Finch-like).

Run every minute from cron. It reads /proc and checks whether Claude Code, Codex, Antigravity,
Cline, Command Code, Qwen Code or Pi (or a child process of theirs) runs inspection tools such as
dmidecode, tpm2_* or xev, or has a command line that references machine identifiers or hardware
data (e.g. a reader such as cat or grep; a bare `echo` is ignored). When it finds something it
explains it and emails an alert. One email per finding per 12 hours.

  python3 -I agent_watch.py            what cron runs: check, and email if needed
  python3 -I agent_watch.py --dry-run  print the mail, send and save nothing
  python3 -I agent_watch.py --show     list agents and children seen right now, no mail
  python3 -I agent_watch.py --show-args  also include the sanitized command line in alerts
                                       (same as AGENT_WATCH_ARGS=1; default is agent+exe+reason)

Mail settings come from environment variables (or a KEY=VALUE file referenced by AGENT_WATCH_ENV):
  SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, MAIL_FROM, MAIL_TO
State file: AGENT_WATCH_STATE (default ~/.local/state/agent-watch/state.json)

Limits: it looks at live processes once per minute, so a command that ends between runs is
missed, and it cannot see a read done inside the agent's own process (auditd as root would).
It never reads payloads or blocks anything.
"""
import datetime as dt
import json
import os
import re
import shlex
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage
from pathlib import Path

CONFIG_KEYS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASSWORD", "MAIL_FROM", "MAIL_TO")
STATE = Path(os.environ.get("AGENT_WATCH_STATE") or
             Path.home() / ".local" / "state" / "agent-watch" / "state.json")
PROC = Path("/proc")
COOLDOWN = 12 * 3600

EXE_NAMES = {
    "claude": "Claude Code", "claude-code": "Claude Code", "codex": "Codex",
    "agy": "Antigravity", "antigravity": "Antigravity", "cline": "Cline",
    "commandcode": "Command Code", "command-code": "Command Code", "command_code": "Command Code",
    "qwen": "Qwen Code", "qwen-code": "Qwen Code", "pi": "Pi", "pi-coding-agent": "Pi",
    "opencode": "OpenCode", "opencode-cli": "OpenCode",
}
SCRIPT_PATTERNS = (
    ("Claude Code", re.compile(r"@anthropic-ai/claude-code|/claude-code/cli\.", re.I)),
    ("Codex", re.compile(r"@openai/codex|/codex/(bin|dist)/", re.I)),
    ("Antigravity", re.compile(r"antigravity", re.I)),
    ("Cline", re.compile(r"(^|/)cline(/|$)|cline-cli|cline-mcp", re.I)),
    ("Command Code", re.compile(r"command[-_]?code", re.I)),
    ("Qwen Code", re.compile(r"@qwen-code/qwen-code|/qwen-code/(lib/)?cli\.(js|mjs)|qwen-code/lib/cli", re.I)),
    ("Pi", re.compile(r"@earendil-works/pi-coding-agent|pi-coding-agent/dist/|pi-launcher\.js", re.I)),
)

# (pattern, key, what the command line means in plain English)
SENSITIVE = (
    (re.compile(r"/etc/machine-id\b", re.I), "machine-id",
     "the command line referenced the unique system identifier (/etc/machine-id), the Linux equivalent of Windows MachineGuid"),
    (re.compile(r"/var/lib/dbus/machine-id\b", re.I), "machine-id",
     "the command line referenced the unique system identifier (/var/lib/dbus/machine-id)"),
    (re.compile(r"/sys/(class|devices/virtual)/dmi(/[^\s]*)?", re.I), "dmi",
     "the command line referenced motherboard/BIOS data: model, serial number and UUID"),
    (re.compile(r"(?:/sys/class/tpm[^\s]*|/dev/tpm[^\s]*|tpm2_[^\s]*)", re.I), "tpm",
     "the command line referenced the TPM security chip"),
    (re.compile(r"/proc/sys/kernel/random/boot_id\b", re.I), "boot-id",
     "the command line referenced the identifier of the current boot"),
    (re.compile(r"/sys/class/net/[^/\s]+/address\b", re.I), "mac",
     "the command line referenced a network interface MAC address"),
    (re.compile(r"/proc/net/(arp|fib_trie)\b", re.I), "network",
     "the command line referenced the neighbour table of the local network"),
    (re.compile(r"/sys/block/[^/\s]+/device/serial\b", re.I), "disk-serial",
     "the command line referenced a disk serial number"),
)

# Programs that can actually read a path given as an argument (shells and interpreters included).
READERS = {
    "cat", "head", "tail", "less", "more", "most", "grep", "egrep", "fgrep", "rg", "ag", "ack",
    "sed", "awk", "gawk", "mawk", "cut", "tr", "sort", "uniq", "strings", "xxd", "hexdump", "hd",
    "od", "base64", "base32", "dd", "cp", "mv", "install", "tar", "gzip", "gunzip", "zcat", "zip",
    "unzip", "7z", "openssl", "jq", "yq", "sqlite3", "stat", "file", "ls", "find", "xargs",
    "python", "python3", "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "sh", "bash",
    "dash", "zsh", "ksh", "fish", "pwsh", "powershell", "cmd", "certutil", "curl", "wget", "scp",
    "sftp", "rsync", "ssh", "nc", "ncat", "socat", "tee",
}
HELP_FLAGS = re.compile(r"(^|[\s'\"])(--help|--version|-help|/\?)(?=$|[\s'\"])")
GREP_LIKE = {"grep", "egrep", "fgrep", "rg", "ag", "ack"}


def command_tokens(cmd):
    """Posix tokens; a quoted shell string (bash -c 'cat /etc/machine-id') is split into words."""
    try:
        parts = shlex.split(cmd, posix=True)
    except ValueError:
        parts = cmd.split()
    tokens = []
    for t in parts:
        if any(c.isspace() for c in t):
            tokens.extend(t.split())
        else:
            tokens.append(t)
    return [x.strip("'\"") for x in tokens]

TOOLS = {
    "dmidecode": "read motherboard, BIOS and serial numbers (dmidecode)",
    "lshw": "inventoried all hardware (lshw)",
    "hwinfo": "inventoried all hardware (hwinfo)",
    "hostnamectl": "queried hostname and OS version (hostnamectl)",
    "systemd-detect-virt": "checked whether the machine is a VM or container",
    "lspci": "listed PCI devices (lspci)",
    "lsusb": "listed USB devices (lsusb)",
    "lsblk": "listed disks and partitions (lsblk)",
    "udevadm": "queried device data (udevadm)",
    "xev": "observed keyboard/mouse events for a few seconds (xev)",
    "xinput": "queried or manipulated input devices (xinput)",
    "xdotool": "queried or sent keyboard/mouse events (xdotool)",
    "evtest": "read raw keyboard/mouse events (evtest)",
    "loginctl": "queried logged-in user sessions (loginctl)",
    "last": "queried login history (last)",
    "lastlog": "queried each user's last login (lastlog)",
    "w": "queried who is logged in (w)",
    "who": "queried logged-in users (who)",
}


class Finding:
    def __init__(self, agent, agent_pid, pid, program, kind, key, why, args=""):
        self.agent, self.agent_pid, self.pid = agent, agent_pid, pid
        self.program, self.kind, self.key, self.why, self.args = program, kind, key, why, args

    def ident(self):
        return f"{self.agent}|{self.kind}|{self.key}|{self.program.lower()}"


# Alert emails leave the machine, so command lines are redacted and truncated.
SECRET_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|passwd|authorization|bearer|private[_-]?key|"
    r"access[_-]?key|client[_-]?secret|cookie)(\s*[:=]?\s+)([^\s'\";]+)")


def sanitize_cmd(cmd, limit=160):
    s = SECRET_RE.sub(lambda m: m.group(1) + m.group(2) + "<redacted>", cmd or "")
    s = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "<redacted-key>", s)
    return s if len(s) <= limit else s[:limit] + "…"


def agent_of(proc):
    for value in (proc.get("exe"), proc.get("comm")):
        base = os.path.basename(value or "").lower()
        if base in EXE_NAMES:
            return EXE_NAMES[base]
    for index, token in enumerate((proc.get("cmd") or "").split()[:2]):
        low = token.lower()
        base = os.path.basename(low)
        if index == 0 and base in EXE_NAMES:
            return EXE_NAMES[base]
        for name, rx in SCRIPT_PATTERNS:
            if rx.search(low):
                return name
    return None


def agent_tree(procs):
    """Return ({agent pid: (name, proc)}, {descendant pid: agent pid})."""
    children = {}
    for p in procs.values():
        children.setdefault(p["ppid"], []).append(p)
    agents = {pid: (name, p) for pid, p in procs.items() if (name := agent_of(p))}
    descendants = {}
    stack = [(pid, pid) for pid in agents]
    while stack:
        pid, root = stack.pop()
        for child in children.get(pid, ()):
            if child["pid"] in descendants or child["pid"] == root:
                continue
            descendants[child["pid"]] = root
            stack.append((child["pid"], root))
    return agents, descendants


def find_findings(procs, include_args=False):
    out = []
    agents, descendants = agent_tree(procs)
    for pid, root in descendants.items():
        p = procs[pid]
        cmd = p.get("cmd") or p.get("exe") or ""
        base = os.path.basename(p.get("exe") or "")
        if not base and cmd:
            base = os.path.basename(cmd.split()[0].strip("'\""))
        base = base.lower()
        name = agents[root][0]
        # By default only the executable name is reported; the command line is opt-in.
        args = sanitize_cmd(cmd) if include_args else ""
        why = TOOLS.get(base)
        if why and not HELP_FLAGS.search(cmd):
            out.append(Finding(name, root, pid, base, "tool", base, why, args))
        elif base.startswith("tpm2_") and not HELP_FLAGS.search(cmd):
            out.append(Finding(name, root, pid, base, "tool", "tpm",
                               f"ran {base} (TPM security chip tool)", args))
        # Only readers: `echo /etc/machine-id` or a similar printer is not a finding.
        if base in READERS:
            tokens = command_tokens(cmd)
            for rx, key, why in SENSITIVE:
                for i, tok in enumerate(tokens):
                    if not rx.fullmatch(tok):
                        continue
                    # grep /etc/machine-id notes.txt searches notes.txt for that text; only
                    # accept a path as the last argument of grep-like tools.
                    if base in GREP_LIKE and i != len(tokens) - 1:
                        continue
                    out.append(Finding(name, root, pid, base, "file", key, why, args))
                    break
    return out


def read_proc(pid, root=PROC):
    d = root / str(pid)
    try:
        stat = (d / "stat").read_text(encoding="utf-8", errors="replace")
        close = stat.rfind(")")
        comm = stat[stat.find("(") + 1:close]
        rest = stat[close + 2:].split()
        ppid = int(rest[1])
        try:
            cmd = (d / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
        except OSError:
            cmd = ""
        try:
            exe = os.readlink(d / "exe")
        except OSError:
            exe = ""
        return {"pid": int(pid), "ppid": ppid, "comm": comm, "cmd": cmd, "exe": exe}
    except (OSError, ValueError, IndexError):
        return None


def read_all_procs(root=PROC):
    procs = {}
    try:
        entries = list(root.iterdir())
    except OSError:
        return procs
    for entry in entries:
        if entry.name.isdigit():
            p = read_proc(entry.name, root)
            if p:
                procs[p["pid"]] = p
    return procs


def compose(findings):
    lines = ["A coding agent ran something that inspects this machine. It is the same kind of data",
             "that Umber Finch in Claude Desktop looked for (stable identifiers: MachineGuid on",
             "Windows; machine-id, motherboard, TPM or network on Linux). This does not prove",
             "malice, but it is worth reviewing.", ""]
    for f in findings:
        lines.append(f"- Agent: {f.agent} (PID {f.agent_pid})")
        lines.append(f"  Program: {f.program} (PID {f.pid})")
        lines.append(f"  What it did: {f.why}.")
        if f.args:
            lines.append(f"  Command: {f.args}")
        lines.append("")
    lines += ["If you were not asking for a hardware/system diagnosis, check why that agent did it.",
              "If it repeats without an explanation, update or suspend the agent until reviewed.",
              "",
              "Process check runs every minute. A command that ends between runs, or a read done",
              "inside the agent's own process, is not seen."]
    n = len(findings)
    subject = f"Alert: {findings[0].agent} inspected the machine" if n == 1 else \
              f"Alert: coding agents inspected the machine ({n} findings)"
    return subject, "\n".join(lines)


def due(findings, state, now):
    alerted = state.get("alerted", {})
    return [f for f in findings if now - alerted.get(f.ident(), 0) >= COOLDOWN]


def load_state(path=None):
    path = path or STATE
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_state(state, path=None):
    path = path or STATE
    path.parent.mkdir(mode=0o700, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state), encoding="utf-8")
    tmp.replace(path)


def load_config(environ=None):
    env = dict(os.environ if environ is None else environ)
    cfg_file = env.get("AGENT_WATCH_ENV")
    if cfg_file and Path(cfg_file).exists():
        for line in Path(cfg_file).read_text(encoding="utf-8").splitlines():
            k, sep, v = line.partition("=")
            if sep and k.strip() in CONFIG_KEYS and k.strip() not in env:
                env[k.strip()] = v.strip().strip('"').strip("'")
    missing = [k for k in CONFIG_KEYS if not env.get(k)]
    return {k: env.get(k) for k in CONFIG_KEYS}, missing


def send(subject, body, config=None):
    config = config or load_config()[0]
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = config["MAIL_FROM"], config["MAIL_TO"], subject
    m.set_content(body)
    host, port = config["SMTP_HOST"], int(config["SMTP_PORT"])
    ctx = ssl.create_default_context()
    if port == 465:
        s = smtplib.SMTP_SSL(host, port, context=ctx, timeout=60)
    else:
        s = smtplib.SMTP(host, port, timeout=60)
        s.starttls(context=ctx)
    with s:
        s.login(config["SMTP_USER"], config["SMTP_PASSWORD"])
        s.send_message(m)


def main():
    args = set(sys.argv[1:])
    now = time.time()
    procs = read_all_procs()
    include_args = ("--show-args" in args) or os.environ.get("AGENT_WATCH_ARGS", "").lower() in ("1", "true", "yes")
    agents, descendants = agent_tree(procs)
    found = find_findings(procs, include_args=include_args)
    print(f"{dt.datetime.now():%F %T} agents={len(agents)} children={len(descendants)} findings={len(found)}")
    if "--show" in args:
        for pid, (name, p) in agents.items():
            print(f"  agent {name} PID {pid}: {sanitize_cmd(p.get('cmd') or p.get('exe'))}")
        for pid, root in descendants.items():
            print(f"  child PID {pid} of PID {root}: {sanitize_cmd(procs[pid].get('cmd') or '')}")
        return 0
    state = load_state()
    pending = due(found, state, now)
    if not pending:
        if "--dry-run" in args:
            print("no new findings")
        return 0
    subject, body = compose(pending)
    if "--dry-run" in args:
        print(subject)
        print(body)
        return 0
    config, missing = load_config()
    if missing:
        print("cannot send email; missing settings: " + ", ".join(missing))
        return 1
    try:
        send(subject, body, config)
    except Exception as e:  # state is not saved, so the next run tries again
        print(f"could not send email: {type(e).__name__}: {e}")
        return 1
    alerted = dict(state.get("alerted", {}))
    for f in pending:
        alerted[f.ident()] = now
    save_state({"alerted": alerted})
    print(f"email sent: {subject}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
