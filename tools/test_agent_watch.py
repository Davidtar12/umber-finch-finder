"""Tests for agent_watch.py. Run: python test_agent_watch.py"""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import agent_watch as aw  # noqa: E402


def P(pid, ppid, exe, cmd, comm=None):
    return {"pid": pid, "ppid": ppid, "exe": exe, "cmd": cmd, "comm": comm or Path(exe).name}


def test_agents():
    cases = [
        (P(1, 0, "/home/u/.local/bin/claude", "claude --print hi"), "Claude Code"),
        (P(2, 0, "/usr/bin/node", "node /x/node_modules/@anthropic-ai/claude-code/cli.js"), "Claude Code"),
        (P(3, 0, "/usr/local/bin/codex", "codex exec"), "Codex"),
        (P(4, 0, "/usr/bin/node", "node /opt/@openai/codex/bin/codex.js"), "Codex"),
        (P(5, 0, "/home/u/.gemini/bin/agy", "/home/u/.gemini/bin/agy"), "Antigravity"),
        (P(6, 0, "/usr/bin/node", "node /opt/cline/server.js"), "Cline"),
        (P(7, 0, "/usr/bin/node", "node /opt/command-code/dist/cli.js"), "Command Code"),
        (P(10, 0, "/usr/lib/node_modules/@qwen-code/qwen-code/lib/cli.js", "node /usr/lib/node_modules/@qwen-code/qwen-code/lib/cli.js"), "Qwen Code"),
        (P(11, 0, "/home/u/.local/bin/qwen", "qwen --version"), "Qwen Code"),
        (P(12, 0, "/usr/bin/node", "node /home/u/.pi/agent/install/releases/1.5.0/node_modules/@earendil-works/pi-coding-agent/dist/main.js"), "Pi"),
        (P(13, 0, "/home/u/.pi/agent/bin/pi", "pi"), "Pi"),
        (P(8, 0, "/usr/bin/python3", "python3 server.py"), None),
        (P(9, 0, "/usr/bin/vim", "vim notes.md"), None),
    ]
    for proc, want in cases:
        assert aw.agent_of(proc) == want, (proc["cmd"], aw.agent_of(proc), want)


def test_opencode_children_are_checked():
    for exe in ("opencode", "opencode-cli"):
        procs = {
            1: P(1, 0, f"/opt/{exe}", exe),
            2: P(2, 1, "/usr/bin/cat", "cat /etc/machine-id"),
            3: P(3, 0, "/opt/opencode-helper", "opencode-helper"),
            4: P(4, 3, "/usr/bin/cat", "cat /etc/machine-id"),
            5: P(5, 0, "/usr/bin/vim", f"vim {exe}"),
            6: P(6, 5, "/usr/bin/cat", "cat /etc/machine-id"),
        }
        assert [(finding.agent, finding.pid) for finding in aw.find_findings(procs)] == [("OpenCode", 2)]


def test_tree_and_findings():
    procs = {
        1: P(1, 0, "/sbin/init", "/sbin/init"),
        10: P(10, 1, "/home/u/.local/bin/claude", "claude --print something"),
        11: P(11, 10, "/usr/bin/cat", "cat /etc/machine-id"),
        12: P(12, 10, "/usr/sbin/dmidecode", "dmidecode -s system-uuid"),
        13: P(13, 11, "/bin/sh", "sh -c cat /sys/class/dmi/id/product_uuid"),
        14: P(14, 1, "/usr/bin/cat", "cat /etc/machine-id"),
        15: P(15, 10, "/usr/bin/tpm2_getpubek", "tpm2_getpubek"),
        20: P(20, 1, "/usr/bin/node", "node app.js"),
        21: P(21, 20, "/usr/bin/cat", "cat /etc/machine-id"),
    }
    agents, desc = aw.agent_tree(procs)
    assert list(agents) == [10] and agents[10][0] == "Claude Code"
    assert set(desc) == {11, 12, 13, 15}
    found = aw.find_findings(procs)
    by_pid = {}
    for f in found:
        by_pid.setdefault(f.pid, []).append(f)
    assert set(by_pid) == {11, 12, 13, 15}, by_pid
    assert by_pid[11][0].key == "machine-id" and by_pid[11][0].kind == "file"
    assert by_pid[12][0].key == "dmidecode" and by_pid[12][0].kind == "tool"
    assert any(f.key == "dmi" for f in by_pid[13])
    assert by_pid[15][0].key == "tpm"
    assert all(f.agent == "Claude Code" and f.agent_pid == 10 for f in found)


def test_echo_and_help_are_not_findings():
    procs = {
        10: P(10, 0, "/home/u/.local/bin/claude", "claude"),
        11: P(11, 10, "/usr/bin/echo", "echo /etc/machine-id"),
        14: P(14, 10, "/usr/bin/printf", "printf /sys/class/dmi/id/product_uuid"),
        12: P(12, 10, "/usr/sbin/dmidecode", "dmidecode --help"),
        13: P(13, 10, "/usr/bin/cat", "cat /etc/machine-id"),
    }
    found = aw.find_findings(procs)
    assert [f.pid for f in found] == [13], found


def test_agent_prompt_mention_is_not_a_finding():
    procs = {10: P(10, 0, "/home/u/.local/bin/claude", "claude --print 'read /etc/machine-id'")}
    assert aw.find_findings(procs) == []


def test_sanitize_redacts_secrets():
    secret = "sk-" + "test1234"  # built at runtime so no real-looking key is stored here
    masked = aw.sanitize_cmd(f"curl -H 'Authorization: Bearer {secret}' https://example.com")
    assert secret not in masked
    masked = aw.sanitize_cmd("curl --token abcdef")
    assert "abcdef" not in masked and "<redacted>" in masked
    assert aw.sanitize_cmd("echo /etc/machine-id") == "echo /etc/machine-id"
    assert len(aw.sanitize_cmd("x" * 500)) < 200
    found = aw.find_findings({
        10: P(10, 0, "/home/u/.local/bin/claude", "claude"),
        11: P(11, 10, "/usr/bin/cat", "cat /etc/machine-id --token abcdef"),
    }, include_args=True)
    assert found and found[0].program == "cat"
    assert "abcdef" not in found[0].args and found[0].args


def test_regex_false_positives():
    agent = P(10, 0, "/home/u/.local/bin/claude", "claude")
    cases = [
        (P(11, 10, "/usr/bin/cat", "cat /etc/machine-id.backup"), False),
        (P(12, 10, "/usr/bin/grep", "grep /etc/machine-id notes.txt"), False),
        (P(13, 10, "/usr/bin/cat", "cat /etc/machine-id"), True),
        (P(14, 10, "/usr/bin/grep", "grep -r foo /etc/machine-id"), True),
    ]
    for proc, expect in cases:
        got = bool(aw.find_findings({10: agent, proc["pid"]: proc}))
        assert got == expect, (proc["cmd"], got, expect)


def test_compose_and_cooldown():
    procs = {
        10: P(10, 0, "/home/u/.local/bin/claude", "claude"),
        11: P(11, 10, "/usr/bin/cat", "cat /etc/machine-id"),
    }
    found = aw.find_findings(procs)
    assert len(found) == 1
    subject, body = aw.compose(found)
    assert "Claude Code" in subject and "identifier" in body
    assert "cat /etc/machine-id" not in body and "cat" in body  # args are opt-in
    subject2, body2 = aw.compose(aw.find_findings(procs, include_args=True))
    assert "cat /etc/machine-id" in body2 and "Command:" in body2
    now = 1_000_000
    f = found[0]
    assert len(aw.due(found, {}, now)) == 1
    assert aw.due(found, {"alerted": {f.ident(): now - 60}}, now) == []
    assert len(aw.due(found, {"alerted": {f.ident(): now - aw.COOLDOWN}}, now)) == 1
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "sub" / "state.json"
        aw.save_state({"alerted": {"x": 1}}, p)
        assert aw.load_state(p) == {"alerted": {"x": 1}}
        p.write_text("{broken", encoding="utf-8")
        assert aw.load_state(p) == {}


def test_config_from_env_file():
    with tempfile.TemporaryDirectory() as t:
        cfg = Path(t) / "watch.env"
        cfg.write_text("SMTP_HOST=smtp.example.com\nSMTP_PORT=587\nSMTP_USER=u\n"
                       "SMTP_PASSWORD=p\nMAIL_FROM=a@example.com\nMAIL_TO=b@example.com\n", encoding="utf-8")
        values, missing = aw.load_config({"AGENT_WATCH_ENV": str(cfg)})
        assert not missing and values["SMTP_HOST"] == "smtp.example.com"
        values, missing = aw.load_config({"SMTP_HOST": "h", "SMTP_PORT": "25", "SMTP_USER": "u",
                                          "SMTP_PASSWORD": "p", "MAIL_FROM": "a@b.c"})
        assert missing == ["MAIL_TO"]


def test_read_proc_fake():
    with tempfile.TemporaryDirectory() as t:
        root = Path(t)
        d = root / "123"
        d.mkdir()
        rest = ["S", "77"] + ["0"] * 17 + ["987654"] + ["0"]
        (d / "stat").write_text("123 (node (x)) " + " ".join(rest), encoding="utf-8")
        (d / "cmdline").write_bytes(b"node\0run.js\0")
        got = aw.read_proc(123, root)
        assert got["pid"] == 123 and got["ppid"] == 77 and got["comm"] == "node (x)"
        assert got["cmd"] == "node run.js" and got["exe"] == ""


def test_cli_dry_run():
    r = subprocess.run([sys.executable, str(HERE / "agent_watch.py"), "--dry-run"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "agents=" in r.stdout


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("PASS agent_watch (agents, tree, findings, explanation, cooldown, config, /proc, --dry-run)")
