"""Readiness must describe this engine, not a port occupied by another process."""

import asyncio
import sys
from types import SimpleNamespace

import pytest

from repeater.main import RepeaterDaemon


@pytest.mark.asyncio
@pytest.mark.parametrize("occupied", [False, True])
async def test_managed_host_requires_http_before_ready(monkeypatch, occupied):
    daemon = RepeaterDaemon({"http": {"enabled": True}})
    events = []

    def start():
        if occupied:
            raise OSError("port occupied")
        events.append("listening")

    async def dispatch():
        events.append("dispatch")

    async def initialize():
        monkeypatch.setattr(daemon, "dispatcher", SimpleNamespace(run_forever=dispatch))

    async def shutdown():
        events.append("shutdown")

    def unsupported(*_):
        raise NotImplementedError

    monkeypatch.setattr(asyncio.get_running_loop(), "add_signal_handler", unsupported)
    monkeypatch.setattr(daemon, "initialize", initialize)
    monkeypatch.setattr(daemon, "_shutdown", shutdown)
    monkeypatch.setattr("repeater.main.HTTPStatsServer", lambda **_: SimpleNamespace(start=start))
    if occupied:
        with pytest.raises(OSError, match="occupied"):
            await daemon.run(on_ready=lambda: events.append("ready"))
        assert events == ["shutdown"]
    else:
        await daemon.run(on_ready=lambda: events.append("ready"))
        assert events == ["listening", "ready", "dispatch", "shutdown"]


def test_service_duplicate_is_not_a_success(tmp_path, monkeypatch):
    from repeater.windows_host import launcher

    args = SimpleNamespace(data_dir=str(tmp_path), log_level=None)
    nested = []

    def active(*args_, **kwargs):
        nested.append(launcher.supervise(args, service=object()))
        nested.append(launcher.supervise(args))
        return 0

    monkeypatch.setattr(launcher, "_run_generations", active)
    assert launcher.supervise(args) == 0
    assert nested == [1, 0]


def test_service_stop_during_generation_restart(tmp_path, monkeypatch):
    import threading

    from repeater.windows_host import launcher

    args = SimpleNamespace(data_dir=str(tmp_path), log_level=None)
    owner = SimpleNamespace(stop=threading.Event())
    launches = []

    def generation(command, stop, service):
        assert service is owner and stop is owner.stop
        launches.append(command)
        stop.set()
        return launcher.RESTART

    monkeypatch.setattr(launcher, "_generation", generation)
    assert launcher.supervise(args, service=owner) == 0
    assert len(launches) == 1 and "-I" in launches[0]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows service events")
def test_worker_signals_only_its_own_generation(monkeypatch):
    from repeater.windows_host.service import readiness_event
    from repeater.windows_host.worker import _notify_owner

    with readiness_event() as previous, readiness_event() as current:
        monkeypatch.setenv("OPENHOP_WORKER_READY", current.name)
        assert not previous.signalled() and not current.signalled()
        _notify_owner()
        assert not previous.signalled() and current.signalled()
