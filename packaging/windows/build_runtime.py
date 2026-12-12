"""Build the private Windows application tree offline, using a build interpreter only."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import zipfile
from contextlib import contextmanager
from pathlib import Path


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(path: Path, expected: str) -> None:
    if path.is_symlink() or digest(path) != expected:
        raise ValueError(f"Unexpected digest for {path.name}")


def inventory(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Unexpected link: {path}")
        if path.is_file():
            result[path.relative_to(root).as_posix()] = digest(path)
    return result


def verify_payload(app: Path, pin: str) -> dict:
    """Preflight the exact runtime tree before starting the installer compiler."""
    verify(app / "bundle.json", pin)
    receipt = json.loads((app / "bundle.json").read_text(encoding="utf-8"))
    files = inventory(app)
    del files["bundle.json"]
    if not files or files != receipt["files"]:
        raise ValueError("Unexpected payload; rebuild in an empty directory")
    return receipt


def verify_ui(root: Path, revision: str) -> None:
    manifest = json.loads((root / "frontend-build.json").read_text(encoding="utf-8"))
    if manifest["source"]["commit"] != revision:
        raise ValueError("Unexpected frontend source")
    assets = inventory(root)
    del assets["frontend-build.json"]
    if "index.html" not in assets or assets != manifest["files"]:
        raise ValueError("Unexpected frontend assets")


def locked_wheels(folder: Path, lock: str) -> dict[str, str]:
    def key(name, version):
        return re.sub("[-_.]+", "-", name.lower()), version

    expected = {}
    for line in lock.splitlines():
        if not line or line.startswith("#"):
            continue
        pin = re.fullmatch(r"([\w.-]+)==([\w.+-]+) --hash=sha256:([0-9a-f]{64})", line)
        if not pin or key(*pin.groups()[:2]) in expected:
            raise ValueError("Missing or duplicate wheel pin")
        expected[key(pin[1], pin[2])] = pin[3]
    result = {}
    for wheel in sorted(folder.iterdir()):
        parts = wheel.name.split("-")
        if wheel.suffix != ".whl" or len(parts) < 5 or key(*parts[:2]) not in expected:
            raise ValueError(f"Unexpected unlocked file: {wheel.name}")
        checksum = expected.pop(key(*parts[:2]))
        verify(wheel, checksum)
        result[wheel.name] = checksum
    if expected or not result:
        raise ValueError(f"Missing wheels: {sorted(expected)}")
    return result


@contextmanager
def destination(output: Path):
    """Publish only a complete new directory beside the staged files."""
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    if any(p.is_symlink() or getattr(p, "is_junction", lambda: False)() for p in output.parents):
        raise ValueError("Use a staging directory without links")
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        app = Path(scratch) / "app"
        app.mkdir()
        yield app
        app.rename(output)


PYTHON = "python-3.15.2-embed-amd64.zip"
PYTHON_HASH = "d012f3aa29cf07436dae8aea1fec0fd195c2612a0b059b1f915ae0afb9ad1f62"

# This probe runs in the target interpreter, never the build environment.
PROBE = """
import importlib.metadata as metadata
import importlib.util as util
import sys, sqlite3, ssl, ctypes, json
from pathlib import Path
import repeater.main, openhop_core, win32gui, win32service, psutil, serial, yaml
import repeater.windows_host.desktop, repeater.windows_host.service
from openhop_core import LocalIdentity
root = Path(sys.executable).resolve().parent
assert sys.flags.isolated and sys.flags.no_user_site
assert sys.version_info[:3] == (3, 15, 2)
assert all(Path(p).resolve().is_relative_to(root) for p in sys.path), sys.path
assert not any(util.find_spec(name) for name in ('pip','pytest','playwright'))
assert len(LocalIdentity().get_public_key()) == 32
assert sqlite3.connect(':memory:').execute('select 1').fetchone() == (1,)
assert all(Path(mod.__file__).resolve().is_relative_to(root)
           for mod in (repeater.main, openhop_core, win32gui, psutil, yaml))
print(json.dumps({d.name: d.version for d in metadata.distributions()}, sort_keys=True))
"""


def build(inputs: Path, output: Path, ui: str) -> None:
    if sysconfig.get_platform() != "win-amd64" or sys.version_info[:3] != (3, 15, 2):
        raise RuntimeError("Use CPython 3.15.2 x64 for Windows")
    if not re.fullmatch("[a-f0-9]{40}", ui):
        raise ValueError("Expected a full RepeaterUI commit")
    verify(inputs / PYTHON, PYTHON_HASH)
    lock = Path(__file__).with_name("requirements-win64.lock").read_text(encoding="ascii")
    projects = (inputs / "projects.lock").read_text(encoding="ascii").splitlines()
    if sorted(line.split("==")[0] for line in projects) != ["openhop_core", "openhop_repeater"]:
        raise ValueError("Pin exactly the Core and Repeater wheels")
    lock = "\n".join([lock, *projects, ""])
    wheels = inputs / "wheels"
    hashes = locked_wheels(wheels, lock)
    with destination(output) as app:
        runtime = app / "runtime"
        with zipfile.ZipFile(inputs / PYTHON) as archive:
            archive.extractall(runtime)
        requirements = app.parent / "requirements.txt"
        requirements.write_text(lock, encoding="ascii")
        site = runtime / "Lib" / "site-packages"
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-m",
                "pip",
                "--isolated",
                "--disable-pip-version-check",
                "install",
                "--quiet",
                "--ignore-installed",
                "--no-index",
                "--no-cache-dir",
                "--no-compile",
                "--only-binary=:all:",
                "--require-hashes",
                "--find-links",
                str(wheels),
                "--target",
                str(site),
                "-r",
                str(requirements),
            ],
            check=True,
        )
        # Discard generated console scripts that point at the build interpreter.
        for name in ("Scripts", "bin"):
            if (site / name).is_dir():
                shutil.rmtree(site / name)
        # Site runs pywin32.pth. The ._pth keeps PYTHONPATH and user site out.
        (runtime / "python315._pth").write_text(
            "python315.zip\n.\nLib/site-packages\nimport site\n", encoding="ascii"
        )
        verify_ui(site / "repeater/web/html", ui)
        for name in ("radio-settings.json", "radio-presets.json"):
            if not json.loads((site / "repeater/presets" / name).read_text(encoding="utf-8")):
                raise ValueError(f"Missing setup data: {name}")
        (app / "icons").mkdir()
        for colour in ("gray", "green", "orange", "red", "yellow"):
            shutil.copyfile(inputs / "icons" / f"{colour}.ico", app / "icons" / f"{colour}.ico")
        result = subprocess.check_output(
            [str(runtime / "python.exe"), "-I", "-B", "-c", PROBE], cwd=app.parent, text=True
        )
        packages = json.loads(result)
        if len(packages) != len(hashes):
            raise ValueError("Installed distribution count differs from lock")
        receipt = {
            "python": {PYTHON: PYTHON_HASH},
            "wheels": hashes,
            "ui": ui,
            "packages": packages,
            "files": inventory(app),
        }
        (app / "bundle.json").write_text(
            json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(f"Verified {len(packages)} packages, {len(receipt['files'])} files; UI {ui}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--ui", required=True)
    options = parser.parse_args()
    build(options.inputs.resolve(), options.output.absolute(), options.ui)
