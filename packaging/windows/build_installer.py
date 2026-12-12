"""Compile a fresh, unsigned lab build. Never publishes or builds a release."""

import argparse
import re
import runpy
import subprocess
from pathlib import Path


def development_version(version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+\.dev[0-9]+", version):
        raise ValueError("Only development versions are accepted")
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--digest", required=True, help="Reviewed SHA-256 of payload/bundle.json")
    options = parser.parse_args()
    root = Path(__file__).resolve().parent
    builder = runpy.run_path(str(root / "build_runtime.py"))
    receipt = builder["verify_payload"](root / "payload", options.digest)
    version = development_version(receipt["packages"]["openhop_repeater"])
    artifact = root / "artifacts" / f"openHop-Repeater-{version}-windows-x64-DEV.exe"
    if artifact.exists():
        raise FileExistsError(artifact)
    subprocess.run(
        [
            str(options.compiler.resolve(strict=True)),
            "/Q",
            f"/DAppVersion={version}",
            "openHop.iss",
        ],
        cwd=root,
        check=True,
    )
    print(builder["digest"](artifact), artifact.name, artifact.stat().st_size)


if __name__ == "__main__":
    main()
