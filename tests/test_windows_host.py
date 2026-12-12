"""Run against the installed package on Windows as well as the source tree."""

import asyncio
import os
import signal

import pytest
import yaml

from repeater.config_manager import ConfigManager
from repeater.main import RepeaterDaemon


def test_replace_existing_settings(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("web: {}", encoding="utf-8")
    mode = path.stat().st_mode
    manager = ConfigManager(str(path), {"web": {"site_name": "Lac du Nord"}})
    assert manager.save_to_file()
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == manager.config
    if os.name == "posix":
        assert path.stat().st_mode == mode


@pytest.mark.asyncio
async def test_console_stop_uses_cooperative_shutdown(monkeypatch):
    daemon = RepeaterDaemon({"http": {"enabled": False}})
    loop = asyncio.get_running_loop()
    stopped = asyncio.Event()
    previous = signal.getsignal(signal.SIGINT)

    class Dispatcher:
        async def run_forever(self):
            callback = signal.getsignal(signal.SIGINT)
            assert callable(callback)
            callback(signal.SIGINT, None)
            await asyncio.wait_for(stopped.wait(), timeout=2)

        async def stop(self):
            stopped.set()

    async def initialize():
        monkeypatch.setattr(daemon, "dispatcher", Dispatcher())

    def unsupported(*args):
        raise NotImplementedError

    monkeypatch.setattr("repeater.main.HTTPStatsServer", lambda **kwargs: None)
    monkeypatch.setattr(loop, "add_signal_handler", unsupported)
    monkeypatch.setattr(daemon, "initialize", initialize)
    monkeypatch.setattr(daemon, "_arm_exit_watchdog", lambda: None)
    await daemon.run()
    assert stopped.is_set() and daemon._shutdown_started
    assert signal.getsignal(signal.SIGINT) is previous


def test_replace_without_posix_file_apis(tmp_path, monkeypatch):
    import repeater.config_manager as manager

    path = tmp_path / "settings.yaml"
    path.write_text("web: {}", encoding="utf-8")

    class WindowsOS:
        name = "nt"

        def __getattr__(self, name):
            if name in {"fchmod", "fchown"}:
                raise AttributeError(name)
            return getattr(os, name)

    monkeypatch.setattr(manager, "os", WindowsOS())
    assert ConfigManager(str(path), {"radio_type": None}).save_to_file()
