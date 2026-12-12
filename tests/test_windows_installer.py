"""Portable guards for the manual Windows installer."""

import runpy
from pathlib import Path

import pytest

WINDOWS = Path(__file__).resolve().parents[1] / "packaging" / "windows"


def test_internal_build_never_accepts_a_release_or_untrusted_version():
    version = runpy.run_path(str(WINDOWS / "build_installer.py"))["development_version"]
    assert version("1.1.6.dev10") == "1.1.6.dev10"
    for unsuitable in ("1.1.6", "1.1.6rc1", "../test", "1.1.6.dev10 /Oelsewhere"):
        with pytest.raises(ValueError):
            version(unsuitable)


def test_host_provisioning_is_inside_install_and_uninstall_transactions():
    # Abort in AfterInstall does not fail setup. Preflight before copying,
    # gate launch on real provisioning and propagate a separate late failure.
    script = (WINDOWS / "openHop.iss").read_text(encoding="utf-8")
    files = script.split("[Files]", 1)[1].split("[Icons]", 1)[0]
    assert "AfterInstall: ProvisionHost" in files.split("installer_host.py", 1)[1]
    prepare = script.split("function PrepareToInstall", 1)[1].split("procedure ProvisionHost")[0]
    assert "--check" in prepare and "Result :=" in prepare
    assert "Check: CanLaunch" in script and "function GetCustomSetupExitCode" in script
    assert "InitializeUninstall" not in script
    remove = script.split("procedure CurUninstallStepChanged", 1)[1]
    assert remove.index("usUninstall") < remove.index("ManageHost(")
    assert "Abort;" in remove


def test_reuse_requires_the_original_directory_operator_and_mode(tmp_path):
    policy = runpy.run_path(str(WINDOWS / "installer_host.py"))
    root = tmp_path / "node"
    root.mkdir()
    (root / "config.yaml").write_text("not parsed by installer", encoding="utf-8")
    (root / "storage").mkdir()
    stamp = policy["state_stamp"](root, "S-1-5-21-1", True)
    check = policy["verify_retained"]
    check(root, stamp, "S-1-5-21-1", True)
    for record, sid, service in [
        (None, "S-1-5-21-1", True),
        (stamp, "S-1-5-21-2", True),
        (stamp, "S-1-5-21-1", False),
    ]:
        with pytest.raises(ValueError):
            check(root, record, sid, service)
    (root / "config.yaml").unlink()
    with pytest.raises(ValueError):
        check(root, stamp, "S-1-5-21-1", True)
    root.rename(tmp_path / "original")
    root.mkdir()
    (root / "config.yaml").touch()
    (root / "storage").mkdir()
    with pytest.raises(ValueError):
        check(root, stamp, "S-1-5-21-1", True)


def test_service_ownership_requires_the_complete_command():
    policy = runpy.run_path(str(WINDOWS / "installer_host.py"))
    args = (r"C:\Program Files\test\python.exe", r"C:\ProgramData\lab node")
    command = policy["service_command"](*args, "S-1-5-21-182-111-888-1001")
    matches = policy["owns_command"]
    assert matches(command, *args)
    for changed in (command + " --other", command.replace("lab node", "other"), command + "x"):
        assert not matches(changed, *args)
