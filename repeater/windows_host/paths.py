"""Installation-owned state. Never use the desktop or service account's home."""

import os
import secrets
from pathlib import Path

import yaml
from openhop_core import LocalIdentity

from repeater.config import resolve_config
from repeater.config_manager import ConfigManager
from repeater.exceptions import ConfigurationError
from repeater.modem_config import normalize_modem_config


def _initialize(path: Path) -> None:
    identity = LocalIdentity()
    # Store the supported binary identity in the same atomic document as setup,
    # rather than committing a config and a separate key in two steps.
    initial = {
        "setup_completed": False,
        "repeater": {
            "node_name": "mesh-repeater-01",
            "identity_key": identity.get_signing_key_bytes(),
            "security": {
                "admin_password": None,
                "guest_password": None,
                "allow_read_only": False,
                "jwt_secret": secrets.token_hex(32),
            },
        },
        "windows_host": {"public_key": identity.get_public_key().hex()},
        "storage": {"storage_dir": str(path.parent / "storage")},
        "http": {"host": "127.0.0.1", "port": 8000, "enabled": True},
        "radio_type": None,
        "radio": {},
        "metrics": {"rrd_enabled": False},
        "plugins": {"enabled": False},
    }
    if not ConfigManager(str(path), initial).save_to_file():
        raise ConfigurationError(f"Cannot save initial configuration in {path.parent}")


def load_host_config(data_dir: Path | None = None) -> tuple[Path, dict]:
    if data_dir is None:
        if not os.environ.get("ProgramData"):
            raise ConfigurationError(
                "ProgramData is unavailable; specify an absolute data directory"
            )
        data_dir = Path(os.environ["ProgramData"]) / "openHop" / "Repeater"
    if not data_dir.is_absolute():
        raise ConfigurationError("The host data directory must be absolute")
    path = data_dir / "config.yaml"
    try:
        data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not any(data_dir.iterdir()):
            # An exclusive create also prevents two first launches issuing two keys.
            (data_dir / "storage").mkdir(mode=0o700)
            _initialize(path)
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        # YAML errors can contain the offending line, including private data.
        raise ConfigurationError(
            f"Cannot read {path}; check access or restore the installation"
        ) from None

    try:
        key = raw["repeater"]["identity_key"]
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError
        if LocalIdentity(seed=key).get_public_key().hex() != raw["windows_host"]["public_key"]:
            raise ValueError
    except (KeyError, TypeError, ValueError, RuntimeError):
        raise ConfigurationError(
            f"Invalid node identity in {path}; restore the original configuration"
        ) from None

    if not isinstance(raw.get("setup_completed"), bool):
        raise ConfigurationError(
            f"Missing setup state in {path}; restore the original configuration"
        )
    if not raw["setup_completed"]:
        raw["radio_type"] = None
        raw.pop("radios", None)
    # LAN access requires separate installer consent, not just a restored host value.
    raw["http"] = {"enabled": True, "host": "127.0.0.1", "port": 8000}
    raw["storage"] = {**raw.get("storage", {}), "storage_dir": str(data_dir / "storage")}
    return path, resolve_config(normalize_modem_config(raw), str(path))
