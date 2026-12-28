"""Tests for app_inspector.py. Run: python test_app_inspector.py"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import app_inspector as ai  # noqa: E402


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
