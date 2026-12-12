"""Tests for setup_wizard modem_usb / modem_tcp branches.

These verify that when the first-run /setup wizard is finished with one of
the two pymc_* hardware tiles selected, api_endpoints.setup_wizard() writes
a config.yaml that matches what get_radio_for_board() expects (see
repeater/config.py and tests/test_radio_config.py).
"""

import json
import threading

import cherrypy
import pytest
import yaml

from repeater.web.api_endpoints import APIEndpoints

# Minimal initial config.yaml the wizard writes into.
_BASE_CONFIG = {
    "repeater": {"node_name": "mesh-repeater-01", "security": {"admin_password": "admin123"}},
    "radio": {},
}

_BASE_REQUEST = {
    "node_name": "pymc-test",
    "admin_password": "supersecret",
    "radio_preset": {
        "frequency": 869.618,
        "spreading_factor": 8,
        "bandwidth": 62.5,
        "coding_rate": 8,
        "tx_power": 22,
    },
}


@pytest.fixture
def wizard_env(tmp_path, monkeypatch):
    """Bootstrap a tempdir with config.yaml + radio-settings.json + mocked cherrypy."""
    config_path = tmp_path / "config.yaml"
    with open(config_path, "w") as f:
        yaml.safe_dump(_BASE_CONFIG, f)

    radio_settings = {
        "hardware": {
            "modem_usb": {
                "name": "openHop Modem (USB-CDC)",
                "radio_type": "modem_usb",
                "tx_power": 22,
                "preamble_length": 16,
            },
            "modem_tcp": {
                "name": "openHop Modem (Wi-Fi / Ethernet)",
                "radio_type": "modem_tcp",
                "tx_power": 22,
                "preamble_length": 16,
            },
        }
    }
    with open(tmp_path / "radio-settings.json", "w") as f:
        json.dump(radio_settings, f)

    # resolve_storage_dir() returns the directory of config_path when the
    # config has no explicit storage_dir set — that's exactly what we want
    # so the wizard finds our radio-settings.json next to config.yaml.
    config = {
        "storage_dir": str(tmp_path),
        "repeater": {
            "node_name": "mesh-repeater-01",
            "security": {"admin_password": "admin123"},
        },
    }
    endpoints = APIEndpoints(config=config, config_path=str(config_path))

    # The wizard ends by starting a daemon thread that sleeps 2s, then calls
    # restart_service(). Stubbing repeater.service_utils is not enough: the stub
    # is undone when the test ends, long before the thread wakes up, so it ran
    # the real restart_service(). In a container (/.dockerenv, cgroup) that
    # schedules os._exit(0), which killed the whole pytest process, with status 0,
    # during some later unrelated test. Never start the restart thread here.
    started_targets = []

    class _NoStartThread(threading.Thread):
        def start(self):
            started_targets.append(self._target)

    monkeypatch.setattr(threading, "Thread", _NoStartThread)

    def _set_request(body):
        # cherrypy.request is a thread-local — populate the bits the handler reads.
        cherrypy.request.method = "POST"
        cherrypy.request.json = body

    return tmp_path, config_path, endpoints, _set_request


def _read_yaml(path):
    with open(path) as f:
        return yaml.safe_load(f)


# ─── modem_usb ─────────────────────────────────────────────────────────


def test_wizard_modem_usb_defaults(wizard_env):
    tmp_path, config_path, endpoints, set_request = wizard_env

    body = dict(_BASE_REQUEST, hardware_key="modem_usb")
    set_request(body)

    result = endpoints.setup_wizard()

    assert result["success"] is True
    assert result["config"]["radio_type"] == "modem_usb"
    assert result["config"]["modem_usb_port"] == "/dev/ttyACM0"
    assert result["config"]["modem_usb_baudrate"] == 921600

    written = _read_yaml(config_path)
    assert written["radio_type"] == "modem_usb"
    assert written["modem_usb"]["port"] == "/dev/ttyACM0"
    assert written["modem_usb"]["baudrate"] == 921600
    assert written["modem_usb"]["lbt_enabled"] is True
    assert written["modem_usb"]["lbt_max_attempts"] == 5
    assert written["radio"]["tx_power"] == 22
    assert written["radio"]["preamble_length"] == 16
    # config.py rejects modem_usb if 'sx1262' / 'ch341' keys leak in — none here.
    assert "sx1262" not in written


def test_wizard_modem_usb_overrides_from_request(wizard_env):
    tmp_path, config_path, endpoints, set_request = wizard_env

    body = dict(
        _BASE_REQUEST,
        hardware_key="modem_usb",
        modem_usb_port="/dev/ttyUSB0",
        modem_usb_baudrate=115200,
    )
    set_request(body)

    result = endpoints.setup_wizard()

    assert result["success"] is True
    written = _read_yaml(config_path)
    assert written["modem_usb"]["port"] == "/dev/ttyUSB0"
    assert written["modem_usb"]["baudrate"] == 115200


# ─── modem_tcp ─────────────────────────────────────────────────────────


def test_wizard_modem_tcp_placeholder(wizard_env):
    """No host in request → wizard writes a sentinel placeholder. config.py
    will then refuse to start with a clear error pointing at modem_tcp.host."""
    tmp_path, config_path, endpoints, set_request = wizard_env

    body = dict(_BASE_REQUEST, hardware_key="modem_tcp")
    set_request(body)

    result = endpoints.setup_wizard()

    assert result["success"] is True
    assert result["config"]["radio_type"] == "modem_tcp"
    assert result["config"]["modem_tcp_host"] == "REPLACE_WITH_MODEM_HOST"
    assert result["config"]["modem_tcp_port"] == 5055

    written = _read_yaml(config_path)
    assert written["radio_type"] == "modem_tcp"
    assert written["modem_tcp"]["host"] == "REPLACE_WITH_MODEM_HOST"
    assert written["modem_tcp"]["port"] == 5055
    assert written["modem_tcp"]["token"] == ""
    assert written["modem_tcp"]["connect_timeout"] == 5.0
    assert written["modem_tcp"]["lbt_enabled"] is True
    # token deliberately stripped from response.
    assert "modem_tcp_token" not in result["config"]


def test_wizard_modem_tcp_full_fields(wizard_env):
    tmp_path, config_path, endpoints, set_request = wizard_env

    body = dict(
        _BASE_REQUEST,
        hardware_key="modem_tcp",
        modem_tcp_host="pymc-3e2834.local",
        modem_tcp_port=6000,
        modem_tcp_token="hunter2",
    )
    set_request(body)

    result = endpoints.setup_wizard()

    assert result["success"] is True
    written = _read_yaml(config_path)
    assert written["modem_tcp"]["host"] == "pymc-3e2834.local"
    assert written["modem_tcp"]["port"] == 6000
    assert written["modem_tcp"]["token"] == "hunter2"
    assert "modem_tcp_token" not in result["config"]
    assert "hunter2" not in str(result)


def test_wizard_accepts_legacy_tcp_fields_but_emits_canonical_config(wizard_env):
    _tmp_path, config_path, endpoints, set_request = wizard_env
    set_request(
        dict(
            _BASE_REQUEST,
            hardware_key="pymc_tcp",
            pymc_tcp_host="legacy.local",
            pymc_tcp_port=6001,
            pymc_tcp_token="legacy-secret",
        )
    )

    result = endpoints.setup_wizard()

    written = _read_yaml(config_path)
    assert result["success"] is True
    assert result["config"]["hardware"] == "modem_tcp"
    assert result["config"]["radio_type"] == "modem_tcp"
    assert result["config"]["modem_tcp_host"] == "legacy.local"
    assert "pymc_tcp" not in written
    assert written["modem_tcp"]["token"] == "legacy-secret"
    assert "legacy-secret" not in str(result)


# ─── KISS regression guard ────────────────────────────────────────────


def test_wizard_kiss_branch_unchanged(wizard_env, tmp_path):
    """Make sure adding the pymc_* branches didn't break the existing KISS path."""
    tmp_path, config_path, endpoints, set_request = wizard_env

    body = dict(_BASE_REQUEST, hardware_key="kiss")
    set_request(body)

    result = endpoints.setup_wizard()

    assert result["success"] is True
    written = _read_yaml(config_path)
    assert written["radio_type"] == "kiss"
    assert written["kiss"]["port"] == "/dev/ttyUSB0"
    assert written["kiss"]["baud_rate"] == 115200


def test_wizard_rejected_after_setup_complete(wizard_env):
    """setup_wizard should be first-run only once config is already initialized."""
    tmp_path, config_path, endpoints, set_request = wizard_env

    configured = {
        "repeater": {"node_name": "already-set", "security": {"admin_password": "verysecret"}},
        "radio_type": "modem_tcp",
        "radio": {
            "frequency": 869618000,
            "spreading_factor": 8,
            "bandwidth": 62500,
            "coding_rate": 8,
        },
    }
    with open(config_path, "w") as f:
        yaml.safe_dump(configured, f)

    body = dict(_BASE_REQUEST, hardware_key="modem_tcp", modem_tcp_host="modem.local")
    set_request(body)

    result = endpoints.setup_wizard()

    assert result["success"] is False
    assert "already complete" in result["error"].lower()


def test_wizard_rejects_short_admin_password(wizard_env):
    _tmp_path, _config_path, endpoints, set_request = wizard_env

    body = dict(_BASE_REQUEST, hardware_key="modem_tcp", admin_password="short7")
    set_request(body)

    result = endpoints.setup_wizard()

    assert result["success"] is False
    assert "at least 8 characters" in result["error"]


def test_native_host_offers_only_supported_modems(wizard_env):
    _, path, api, set_request = wizard_env
    api.config["windows_host"] = {"public_key": "test"}
    options = api.hardware_options()["hardware"]
    assert [item["key"] for item in options] == ["modem_tcp", "modem_usb"]
    assert "/dev/" not in json.dumps(options)
    assert options[1]["config"]["serial_port_format"] == "COM"
    original = path.read_bytes()
    for unsupported in ("kiss", "waveshare", "sx1262_ch341"):
        set_request(dict(_BASE_REQUEST, hardware_key=unsupported))
        assert not api.setup_wizard()["success"]
        assert path.read_bytes() == original


def test_wizard_atomic_failure_keeps_setup_open(wizard_env, monkeypatch):
    _, path, api, set_request = wizard_env
    set_request(dict(_BASE_REQUEST, hardware_key="modem_tcp", modem_tcp_host="127.0.0.1"))
    original = path.read_bytes()

    def deny(*args):
        raise PermissionError("denied")

    monkeypatch.setattr("os.replace", deny)
    assert not api.setup_wizard()["success"]
    assert path.read_bytes() == original
    assert not api.config.get("setup_completed")


@pytest.mark.parametrize("port", ["", "/dev/ttyACM0", "COM0", "COM-1", "USB1"])
def test_native_rejects_invalid_usb_port(wizard_env, port):
    _, path, api, set_request = wizard_env
    api.config["windows_host"] = {}
    original = path.read_bytes()
    set_request(dict(_BASE_REQUEST, hardware_key="modem_usb", modem_usb_port=port))
    result = api.setup_wizard()
    assert not result["success"] and "COM" in result["error"]
    assert path.read_bytes() == original


def test_native_high_com_port(wizard_env):
    _, path, api, set_request = wizard_env
    api.config["windows_host"] = {}
    set_request(dict(_BASE_REQUEST, hardware_key="modem_usb", modem_usb_port="COM128"))
    assert api.setup_wizard()["success"]
    assert _read_yaml(path)["modem_usb"]["port"] == "COM128"


@pytest.mark.parametrize("host,port", [("", 5055), ("localhost", 0), ("localhost", 65536)])
def test_native_tcp_needs_destination(wizard_env, host, port):
    _, path, api, set_request = wizard_env
    api.config["windows_host"] = {}
    original = path.read_bytes()
    set_request(
        dict(_BASE_REQUEST, hardware_key="modem_tcp", modem_tcp_host=host, modem_tcp_port=port)
    )
    result = api.setup_wizard()
    assert not result["success"] and "TCP" in result["error"]
    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "change",
    [
        {"radio_type": "sx1262_ch341"},
        {"radio_type": "modem_usb", "modem_usb": {"port": "/dev/ttyACM0"}},
        {"radios": [{"id": "a", "radio_type": "kiss"}]},
    ],
)
def test_native_restore_rejects_incompatible_modem_without_mutation(wizard_env, change):
    _, path, api, set_request = wizard_env
    api.config["windows_host"] = {}
    original = path.read_bytes()
    set_request({"config": change})
    result = api.config_import()
    assert not result["success"] and "Windows" in result["error"]
    assert path.read_bytes() == original
    assert "radio_type" not in api.config and "radios" not in api.config


def test_windows_restart_not_systemd(wizard_env, monkeypatch):
    from types import SimpleNamespace

    _, _, api, set_request = wizard_env
    api.config["windows_host"] = {}
    requests = []
    api.daemon_instance = SimpleNamespace(request_restart=lambda: requests.append(True) or True)
    monkeypatch.setattr(
        "repeater.service_utils.restart_service", lambda: pytest.fail("not systemd")
    )
    set_request(dict(_BASE_REQUEST, hardware_key="modem_tcp", modem_tcp_host="127.0.0.1"))
    assert api.setup_wizard()["success"]
    assert requests == [True]
    assert api.restart_service()["success"]
    assert requests == [True, True]


def test_windows_restore_save_failure_is_not_live(wizard_env, monkeypatch):
    _, path, api, set_request = wizard_env
    api.config["windows_host"] = {}
    original = path.read_bytes()
    set_request({"config": {"radio_type": "modem_usb", "modem_usb": {"port": "COM129"}}})

    def deny(*_):
        raise PermissionError("denied")

    monkeypatch.setattr("os.replace", deny)
    assert not api.config_import()["success"]
    assert path.read_bytes() == original
    assert "radio_type" not in api.config


def test_windows_full_backup_restores_expanded_identity(wizard_env):
    from repeater.keygen import generate_meshcore_keypair
    from repeater.windows_host.paths import load_host_config

    root, _, _, set_request = wizard_env
    path, config = load_host_config(root / "imported")
    api = APIEndpoints(config=config, config_path=str(path))
    public, private = generate_meshcore_keypair()
    set_request({"config": {"repeater": {"identity_key": private.hex()}}})
    assert api.config_import()["success"]
    _, after = load_host_config(path.parent)
    assert after["windows_host"]["public_key"] == public.hex()


def test_windows_restore_rejects_malformed_identity(wizard_env):
    _, path, api, set_request = wizard_env
    api.config["windows_host"] = {}
    original = path.read_bytes()
    set_request({"config": {"repeater": {"identity_key": "aa"}}})
    assert not api.config_import()["success"]
    assert original == path.read_bytes()


def test_windows_explicit_vanity_change_preserves_new_identity(wizard_env):
    from repeater.windows_host.paths import load_host_config

    root, _, _, set_request = wizard_env
    path, config = load_host_config(root / "vanity")
    api = APIEndpoints(config=config, config_path=str(path))
    set_request({"prefix": "A", "apply": True})
    result = api.generate_vanity_key()
    assert result["success"]
    _, after = load_host_config(path.parent)
    assert after["windows_host"]["public_key"] == result["data"]["public_hex"].lower()
