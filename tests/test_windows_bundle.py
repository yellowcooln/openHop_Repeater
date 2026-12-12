"""Offline Windows application staging tests; no Windows interpreter required here."""

import hashlib
import runpy
from pathlib import Path

import pytest

WINDOWS = Path(__file__).resolve().parents[1] / "packaging" / "windows"


def test_rejects_unverified_inputs_before_creating_output(tmp_path):
    builder = runpy.run_path(str(WINDOWS / "build_runtime.py"))
    source = tmp_path / "python.zip"
    source.write_bytes(b"wrong version")
    with pytest.raises(ValueError, match="digest"):
        builder["verify"](source, "0" * 64)
    builder["verify"](source, hashlib.sha256(source.read_bytes()).hexdigest())


def test_verified_ui_checks_all_assets_and_source(tmp_path):
    import json

    check = runpy.run_path(str(WINDOWS / "build_runtime.py"))["verify_ui"]
    index = tmp_path / "index.html"
    index.write_bytes(b"hello")
    manifest = {
        "source": {"commit": "a" * 40},
        "files": {"index.html": hashlib.sha256(index.read_bytes()).hexdigest()},
    }
    (tmp_path / "frontend-build.json").write_text(json.dumps(manifest), encoding="utf-8")
    check(tmp_path, "a" * 40)
    with pytest.raises(ValueError, match="source"):
        check(tmp_path, "b" * 40)
    index.write_bytes(b"different")
    with pytest.raises(ValueError, match="assets"):
        check(tmp_path, "a" * 40)


def test_wheelhouse_is_exact_and_pins_project_wheels(tmp_path):
    resolve = runpy.run_path(str(WINDOWS / "build_runtime.py"))["locked_wheels"]
    name = "openhop_core-1.1.4+windows.abc-py3-none-any.whl"
    wheel = tmp_path / name
    wheel.write_bytes(b"lab")
    pin = hashlib.sha256(wheel.read_bytes()).hexdigest()
    lock = f"openhop-core==1.1.4+windows.abc --hash=sha256:{pin}"
    assert resolve(tmp_path, lock) == {name: pin}
    wheel.write_bytes(b"changed")
    with pytest.raises(ValueError, match="digest"):
        resolve(tmp_path, lock)
    wheel.write_bytes(b"lab")
    (tmp_path / "unexpected-1-py3-none-any.whl").touch()
    with pytest.raises(ValueError, match="unlocked"):
        resolve(tmp_path, lock)
    wheel.unlink()
    with pytest.raises(ValueError):
        resolve(tmp_path, lock)


def test_output_collision_never_touches_an_existing_tree(tmp_path):
    stage = runpy.run_path(str(WINDOWS / "build_runtime.py"))["destination"]
    live = tmp_path / "already here"
    live.mkdir()
    marker = live / "untouched"
    marker.write_bytes(b"original")
    with pytest.raises(FileExistsError), stage(live):
        pytest.fail("existing target accepted")
    assert marker.read_bytes() == b"original"
    new = tmp_path / "clean build"
    with pytest.raises(RuntimeError), stage(new) as folder:
        (folder / "incomplete").touch()
        raise RuntimeError("abort")
    assert not new.exists()
    with stage(new) as folder:
        (folder / "complete").touch()
        assert not new.exists()
    assert (new / "complete").is_file()


def test_installer_refuses_missing_or_changed_files(tmp_path):
    import json

    verify = runpy.run_path(str(WINDOWS / "build_runtime.py"))["verify_payload"]
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    python = runtime / "python.exe"
    python.write_bytes(b"sample")
    digest = hashlib.sha256(python.read_bytes()).hexdigest()
    manifest = {"files": {"runtime/python.exe": digest}}
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    verify(tmp_path, pin)
    with pytest.raises(ValueError, match="digest"):
        verify(tmp_path, "b" * 64)
    extra = tmp_path / "leftover.dll"
    extra.touch()
    with pytest.raises(ValueError, match="payload"):
        verify(tmp_path, pin)
    extra.unlink()
    python.write_bytes(b"different")
    with pytest.raises(ValueError, match="payload"):
        verify(tmp_path, pin)
    python.unlink()
    with pytest.raises(ValueError, match="payload"):
        verify(tmp_path, pin)
