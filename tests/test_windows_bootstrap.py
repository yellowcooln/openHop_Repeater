"""Windows host data must not depend on the launching account or cwd."""

from pathlib import Path

import pytest
import yaml

from repeater.config import NullRadio, get_radio_for_board
from repeater.config_manager import ConfigManager
from repeater.exceptions import ConfigurationError


def test_first_run_and_restart(tmp_path, monkeypatch):
    from repeater.windows_host.paths import load_host_config

    root = tmp_path / "Node data"
    monkeypatch.setenv("ProgramData", str(root))
    monkeypatch.chdir(tmp_path)
    path, config = load_host_config()
    assert path == root / "openHop" / "Repeater" / "config.yaml"
    assert Path(config["storage"]["storage_dir"]) == path.parent / "storage"
    assert config["http"] == {"host": "127.0.0.1", "port": 8000, "enabled": True}
    assert config["setup_completed"] is False
    assert isinstance(get_radio_for_board(config), NullRadio)
    assert config["repeater"]["security"]["jwt_secret"]
    key = config["repeater"]["identity_key"]
    assert isinstance(key, bytes) and len(key) == 32
    saved = yaml.safe_load(path.read_text(encoding="utf-8"))
    saved["web"] = {"site_name": "Río Hill"}
    assert ConfigManager(str(path), saved).save_to_file()
    monkeypatch.chdir(root)
    again, loaded = load_host_config(path.parent)
    assert again == path
    assert loaded["web"]["site_name"] == "Río Hill"
    assert loaded["repeater"]["identity_key"] == key


@pytest.mark.parametrize(
    "bad", [None, b"damaged", bytes(range(32))], ids=["missing", "short", "changed"]
)
def test_damaged_identity_never_regenerates(tmp_path, monkeypatch, bad):
    from repeater.windows_host.paths import load_host_config

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "profile"))
    path, _ = load_host_config(tmp_path)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if bad is None:
        del data["repeater"]["identity_key"]
        data["repeater"]["identity_file"] = str(tmp_path / "fallback.key")
    else:
        data["repeater"]["identity_key"] = bad
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    before = path.read_bytes()
    with pytest.raises(ConfigurationError, match="identity"):
        load_host_config(tmp_path)
    assert path.read_bytes() == before
    assert not (tmp_path / "fallback.key").exists()


def test_incomplete_install_is_not_new(tmp_path):
    from repeater.windows_host.paths import load_host_config

    (tmp_path / "storage").mkdir()
    with pytest.raises(ConfigurationError, match="restore"):
        load_host_config(tmp_path)
    assert not (tmp_path / "config.yaml").exists()


def test_denied_commit_never_returns_an_unsaved_identity(tmp_path, monkeypatch):
    from repeater.windows_host.paths import load_host_config

    def deny(*args):
        raise PermissionError("denied")

    monkeypatch.setattr("os.replace", deny)
    with pytest.raises(ConfigurationError, match="Cannot save"):
        load_host_config(tmp_path)
    assert not (tmp_path / "config.yaml").exists()
    assert not list(tmp_path.glob(".config-*"))


def test_incomplete_setup_cannot_activate_radio_or_lan(tmp_path):
    from repeater.windows_host.paths import load_host_config

    path, config = load_host_config(tmp_path)
    config.update(radio_type="modem_tcp", radios=[{"id": "a", "radio_type": "modem_usb"}])
    config["http"]["host"] = "0.0.0.0"
    assert ConfigManager(str(path), config).save_to_file()
    _, loaded = load_host_config(tmp_path)
    assert not loaded.get("radio_type") and not loaded.get("radios")
    assert loaded["http"]["host"] == "127.0.0.1"
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["radios"]
