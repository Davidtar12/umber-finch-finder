"""Tests for app_inspector.py. Run: python test_app_inspector.py"""
import subprocess
import sys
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


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("PASS test_app_inspector")
