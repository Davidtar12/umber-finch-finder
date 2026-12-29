"""Tests for app_inspector.py. Run: python test_app_inspector.py"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import app_inspector as ai  # noqa: E402


def test_history_reports_only_selected_evidence():
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        (folder / "umber-finch.json").write_text('{"private":"SECRET_VALUE"}', encoding="utf-8")
        (folder / "umber-finch-2.json").write_text("broken", encoding="utf-8")
        (folder / "main.log").write_text(
            "2026-12-28 12:00:00 [info] [other] worker forked\n"
            "2026-12-28 12:01:00 [info] [umber-finch] worker forked\n"
            "2026-12-28 12:02:00 [info] example: [umber-finch] worker forked\n"
            "2026-12-28 12:03:00 [info] [umber-finch] worker forked was never seen\n"
            "example: [umber-finch] worker forked SECRET_VALUE\n"
            "[umber-finch] worker forked\n", encoding="utf-8")
        result = ai.claude_history(folder)
        assert [r["status"] for r in result["records"]] == ["valid JSON", "malformed", "not found"]
        assert result["worker_starts"] == ["2026-12-28 12:01:00"]
        assert "SECRET_VALUE" not in json.dumps(result)
        assert "unresolved" in result["records"][0]["meaning"]
        assert ai.claude_history(folder / "missing")["unavailable"] == ["data folder"]
        with patch.object(Path, "iterdir", side_effect=PermissionError):
            assert ai.claude_history(folder)["unavailable"] == ["data folder"]


def test_evidence_hash_offsets_and_privacy():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "artifact.bin"
        path.write_bytes(b"abcumber-finch")
        first = ai.artifact_evidence(path, "19.56994.1", "fixture")
        second = ai.artifact_evidence(path, "19.56994.1", "fixture")
        assert first == second
        assert any(m["marker"] == "umber-finch" and m["offset"] == 3 for m in first["matches"])
        assert temp not in json.dumps(first)
        path.write_bytes(b"xbcumber-finch")
        assert ai.artifact_evidence(path, None, None)["sha256"] != first["sha256"]


def test_history_cli_with_archive_and_unavailable_logs():
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        archive = folder / "private-app.asar"
        archive.write_bytes(b"umber-finch")
        args = [sys.executable, str(HERE / "app_inspector.py"), "--claude-history", temp,
                "--version", "19.56994.1", "--app", str(archive), "--share", "--json"]
        result = subprocess.run(args, capture_output=True, text=True, timeout=60)
        data = json.loads(result.stdout)
        assert result.returncode == 2 and data["unavailable"] == ["readable logs"]
        assert data["package_marker"] is True and data["version"] == "19.56994.1"
        assert temp not in result.stdout and archive.name not in result.stdout
        (folder / "logs").mkdir()
        (folder / "logs" / "main.log").write_text("[other] worker forked", encoding="utf-8")
        (folder / "umber-finch-3.json").write_text('{"private":"DUMMY"}', encoding="utf-8")
        result = subprocess.run(args, capture_output=True, text=True, timeout=60)
        data = json.loads(result.stdout)
        assert result.returncode == 0 and data["logs_read"] == 1
        assert data["worker_starts"] == [] and "DUMMY" not in result.stdout
        assert data["records"][2]["meaning"] == "unresolved for this build"


def test_evidence_cli_counts_boundary_match_once():
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "artifact.bin"
        offset = 1024 * 1024 - 3
        path.write_bytes(b"x" * offset + b"umber-finch")
        result = subprocess.run([sys.executable, str(HERE / "app_inspector.py"),
                                 f"--evidence={path}"], capture_output=True, text=True, timeout=60)
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["matches"] == [{"marker": "umber-finch", "encoding": "ascii", "offset": offset}]
        assert data["version"] == "unknown" and temp not in result.stdout


def test_new_share_modes_accept_safe_labels_without_echoing_private_values():
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        artifact = folder / "private-artifact-name.bin"
        artifact.write_bytes(b"abc")
        command = [sys.executable, str(HERE / "app_inspector.py")]
        history = ["--claude-history", temp, "--share", "--json"]
        evidence = ["--evidence", str(artifact), "--share", "--version", "1.100.3"]
        for mode, option in ((history, "--version"), (evidence[:-2], "--version"),
                             (evidence, "--revision")):
            for private in ("PRIVATE_MARKER/file", r"C:\PRIVATE_MARKER\file"):
                result = subprocess.run(command + mode + [option, private],
                                        capture_output=True, text=True, timeout=60)
                assert result.returncode == 2
                assert "PRIVATE_MARKER" not in result.stdout + result.stderr
        result = subprocess.run(command + evidence + ["--revision", "5f9e30a"],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0
        data = json.loads(result.stdout)
        assert data["version"] == "1.100.3" and data["tool_revision"] == "5f9e30a"
        assert data["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        assert "private-artifact-name.bin" not in result.stdout + result.stderr


def test_share_missing_input_warning_hides_path():
    with tempfile.TemporaryDirectory() as temp:
        missing = Path(temp) / "PRIVATE_MARKER"
        result = subprocess.run([sys.executable, str(HERE / "app_inspector.py"),
                                 "--json", "--share", str(missing)],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0 and json.loads(result.stdout)["files_scanned"] == 0
        assert "warning" in result.stderr and "PRIVATE_MARKER" not in result.stdout + result.stderr


def test_windows_default_scan_includes_opencode_desktop_and_cli():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        resources = root / "Programs" / "ai.opencode.desktop" / "resources"
        resources.mkdir(parents=True)
        standalone = root / ".opencode" / "bin" / "opencode.exe"
        standalone.parent.mkdir(parents=True)
        archive = resources / "app.asar"
        backend = resources / "opencode-cli.exe"
        launcher = resources.parent / "OpenCode.exe"
        for path in (standalone, archive, backend, launcher):
            path.touch()
        unrelated = resources / "other.exe"
        unrelated.touch()
        with patch.dict(os.environ, {"LOCALAPPDATA": temp, "APPDATA": temp,
                                     "ProgramFiles": temp, "ProgramFiles(x86)": temp}), \
                patch.object(Path, "home", return_value=root), \
                patch.object(ai.sys, "platform", "win32"), \
                patch.object(ai, "_store_asars", return_value=[]):
            targets = ai.default_targets()
        assert all(targets.count(path) == 1 for path in (standalone, archive, backend, launcher))
        assert unrelated not in targets


def test_share_rejects_empty_claude_history_path():
    result = subprocess.run([sys.executable, str(HERE / "app_inspector.py"),
                             "--claude-history", "", "--share"],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 2
    assert "--claude-history requires a nonempty folder path" in result.stderr
    assert "Traceback" not in result.stderr


def test_markers_shape():
    assert all(len(m) == 3 for m in ai.MARKERS)
    names = {m[0] for m in ai.MARKERS}
    assert {"umber-finch", "umberFinch", "device_check_token", "MachineGuid"} <= names
    assert {m[0] for m in ai.MARKERS if m[2]} == {"umber-finch", "umberFinch", "device_check_token"}


def test_self_test_and_cli():
    assert ai.self_test() == 0
    r = subprocess.run([sys.executable, str(HERE / "app_inspector.py"), "--self-test"],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "PASS app_inspector" in r.stdout, r.stderr
    r = subprocess.run([sys.executable, str(HERE / "app_inspector.py"), "--json",
                        str(HERE / "app_inspector.py")], capture_output=True, text=True, timeout=60)
    assert r.returncode in (0, 1), r.stderr
    assert '"findings"' in r.stdout


def test_docs_and_self_are_skipped():
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "README.md").write_text("umber-finch umberFinch device_check_token MachineGuid", encoding="utf-8")
        (d / "blob.bin").write_bytes(b"nothing to see")
        r = subprocess.run([sys.executable, str(HERE / "app_inspector.py"), "--json", str(d)],
                           capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
        assert data["findings"] == [] and data["files_scanned"] == 1, data
        r = subprocess.run([sys.executable, str(HERE / "app_inspector.py"), "--json",
                            str(HERE / "app_inspector.py")], capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
        assert data["files_scanned"] == 0 and data["findings"] == [], data


def test_json_snippet_opt_in_and_share_mode():
    with tempfile.TemporaryDirectory() as t:
        d = Path(t)
        (d / "a.bin").write_bytes(b"private-context umber-finch")
        r = subprocess.run([sys.executable, str(HERE / "app_inspector.py"), "--json", str(d)],
                           capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
        assert data["findings"] and data["findings"][0]["snippet"] == ""
        r = subprocess.run([sys.executable, str(HERE / "app_inspector.py"), "--json", "--detail", str(d)],
                           capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
        assert data["findings"][0]["snippet"]
        r = subprocess.run([sys.executable, str(HERE / "app_inspector.py"), "--json", "--share", str(d)],
                           capture_output=True, text=True, timeout=60)
        data = json.loads(r.stdout)
        assert data["findings"][0]["file"] == "a.bin" and data["findings"][0]["snippet"] == ""


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("PASS test_app_inspector")
