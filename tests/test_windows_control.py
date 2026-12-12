"""Live desktop controls against real temporary saved settings and no physical radio."""

import json
from types import SimpleNamespace

import pytest
import yaml

from repeater.config_manager import ConfigManager
from repeater.windows_host.control import EngineControl


@pytest.fixture
def daemon(tmp_path):
    config = {
        "setup_completed": True,
        "radio_type": "modem_tcp",
        "repeater": {
            "node_name": "West Ridge",
            "mode": "forward",
            "security": {"admin_password": "TEST_PRIVATE"},
        },
    }
    instance = SimpleNamespace(
        config=config,
        repeater_handler=SimpleNamespace(config=config),
        radio=SimpleNamespace(_sock=None),
        _shutdown_started=False,
        _stop_requested=False,
    )
    manager = ConfigManager(str(tmp_path / "settings.yaml"), config, instance)
    assert manager.save_to_file()
    instance.config_manager = manager
    return instance


def test_status_and_mode_use_live_owner(daemon):
    host = EngineControl(daemon, service=False)
    before = host("status")
    assert before["snapshot"]["name"] == "West Ridge"
    assert before["snapshot"]["link"] == "TCP disconnected"
    assert before["snapshot"]["disconnected"]
    assert before["snapshot"]["traffic"] is None
    assert "TEST_PRIVATE" not in json.dumps(before)
    assert host("mode:forward:no_tx") == {
        "result": "applied",
        "effective": "no_tx",
        "persisted": True,
    }
    assert daemon.repeater_handler.config["repeater"]["mode"] == "no_tx"
    assert host("mode:forward:monitor")["result"] == "stale"
    assert host("status")["snapshot"]["mode"] == "no_tx"
    assert host("mode:no_tx:monitor")["result"] == "applied"
    assert host("mode:monitor:forward")["result"] == "applied"


def test_service_and_setup_never_offer_process_control(daemon):
    daemon.config["setup_completed"] = False
    host = EngineControl(daemon, service=True)
    daemon.config["setup_completed"] = True  # old worker giving way to setup restart
    assert host("status")["snapshot"]["setup"]
    for command in (
        "stop",
        "restart",
        "mode:forward:no_tx",
        "mode",
        "read_config",
        "mode::monitor",
    ):
        assert host(command) == {"result": "denied"}
    assert daemon.config["repeater"]["mode"] == "forward"


def test_desktop_stop_does_not_restart(daemon):
    events = []
    daemon.request_restart = lambda: events.append("restart") or True
    host = EngineControl(daemon, service=False, stop=lambda: events.append("stop"))
    assert host("restart") == {"result": "accepted"}
    assert host("stop") == {"result": "accepted"}
    assert events == ["restart", "stop"]
    daemon._stop_requested = True
    for command in ("status", "restart", "mode:forward:no_tx"):
        assert host(command) == {"result": "stopping"}


def test_separate_live_and_saved_mode(daemon, monkeypatch):
    host = EngineControl(daemon, service=True)
    for command in ("stop", "restart", "mode:forward:bad", "mode:forward:monitor:extra"):
        assert host(command) == {"result": "denied"}
    monkeypatch.setattr(daemon.config_manager, "_persist_config", lambda *_: False)
    assert host("mode:forward:no_tx") == {
        "result": "unconfirmed",
        "effective": "no_tx",
        "persisted": False,
    }
    daemon.repeater_handler.config = {"repeater": {"mode": "monitor"}}
    assert host("status")["snapshot"]["mode"] == ""
    assert host("mode:no_tx:forward")["result"] == "stale"


def test_stale_menu_cannot_resume_tx_during_web_save(daemon, monkeypatch):
    import threading
    from concurrent.futures import ThreadPoolExecutor

    import cherrypy

    from repeater.web.api_endpoints import APIEndpoints

    api = APIEndpoints.__new__(APIEndpoints)
    api.config = daemon.config
    api.config_manager = daemon.config_manager
    monkeypatch.setattr(api, "_set_cors_headers", lambda: None)
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="POST", json={"mode": "no_tx"}))
    host = EngineControl(daemon, service=False)
    entered, release = threading.Event(), threading.Event()
    save = api.config_manager.update_and_save

    def delayed(**kwargs):
        entered.set()
        assert release.wait(3)
        return save(**kwargs)

    monkeypatch.setattr(api.config_manager, "update_and_save", delayed)
    with ThreadPoolExecutor(max_workers=2) as pool:
        web = pool.submit(api.set_mode)
        try:
            assert entered.wait(3)
            local = pool.submit(host, "mode:forward:monitor")
            from concurrent.futures import wait

            assert not wait([local], timeout=0.1).done
        finally:
            release.set()
        assert web.result()["success"]
        assert local.result()["result"] == "stale"
    assert host("status")["snapshot"]["mode"] == "no_tx"


def test_missing_radio_and_lost_runtime_do_not_show_connected(daemon):
    host = EngineControl(daemon, service=False)
    daemon.radio = None
    assert host("status")["snapshot"]["link"] == "TCP unavailable"
    daemon.config["radios"] = [
        {"id": "tcp", "radio_type": "modem_tcp"},
        {"id": "usb", "radio_type": "modem_usb"},
    ]
    tcp = SimpleNamespace(_sock=object())
    daemon.radio = SimpleNamespace(fabric=SimpleNamespace(radios={"tcp": tcp}))
    assert host("status")["snapshot"]["link"] == "TCP + USB unavailable"
    tcp._sock = None
    assert host("status")["snapshot"]["link"] == "TCP + USB disconnected"


def test_observed_disk_state_unknown_after_read_failure(daemon, monkeypatch):
    host = EngineControl(daemon, service=True)

    def unreadable(*args):
        raise yaml.YAMLError("TEST_PRIVATE")

    monkeypatch.setattr(yaml, "safe_load", unreadable)
    assert host("mode:forward:no_tx") == {
        "effective": "no_tx",
        "result": "unconfirmed",
        "persisted": None,
    }


def test_cached_traffic_is_reported_without_scanning_history(daemon, tmp_path, monkeypatch):
    from repeater.data_acquisition.radio_traffic import RadioTraffic
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler

    db = SQLiteHandler(tmp_path)
    monitor = RadioTraffic(db)
    host = EngineControl(daemon, service=False, traffic=monitor)
    assert host("status")["snapshot"]["traffic"] is None
    monitor._received(None, None, {})
    monitor._sent(None)
    monitor._sent(None)
    monitor._refresh()

    def forbidden(*args, **kwargs):
        raise AssertionError("A status poll must never query SQLite")

    monkeypatch.setattr(db, "radio_traffic", forbidden)
    for _ in range(3):
        assert json.loads(json.dumps(host("status")))["snapshot"]["traffic"] == [1, 2]
