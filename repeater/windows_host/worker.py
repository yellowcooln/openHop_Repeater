"""Native host child. Each generation gets fresh CherryPy and asyncio state."""

import asyncio
import os
import signal
import threading
from contextlib import ExitStack
from pathlib import Path

from repeater.windows_host.launcher import RESTART


def _notify_owner() -> None:
    name = os.environ.pop("OPENHOP_WORKER_READY", None)
    if name is not None:
        import win32con
        import win32event

        event = win32event.OpenEvent(win32con.EVENT_MODIFY_STATE, False, name)
        try:
            win32event.SetEvent(event)
        finally:
            event.Close()


async def run_worker(daemon) -> int:
    loop = asyncio.get_running_loop()
    restarting = threading.Event()

    def shutdown():
        daemon._signal_shutdown(signal.SIGTERM, loop)

    def request_restart():
        if daemon._stop_requested or daemon._shutdown_started:
            return False
        # Return the HTTP response before graceful shutdown starts. The
        # supervisor will not launch a successor until this process exits.
        loop.call_soon_threadsafe(loop.call_later, 1.0, shutdown)
        restarting.set()
        return True

    def watch_owner():
        try:
            os.read(0, 1)
        except OSError:
            pass
        try:
            loop.call_soon_threadsafe(shutdown)
        except RuntimeError:
            pass  # already closed

    daemon.request_restart = request_restart
    threading.Thread(target=watch_owner, daemon=True, name="host-owner").start()
    service = "OPENHOP_WORKER_READY" in os.environ
    with ExitStack() as resources:

        def ready():
            if os.name == "nt":
                from repeater.data_acquisition.radio_traffic import RadioTraffic
                from repeater.windows_host.control import EngineControl
                from repeater.windows_host.pipe import serve

                def stop():
                    restarting.clear()
                    loop.call_soon_threadsafe(loop.call_later, 0.25, shutdown)

                operator = os.environ.pop("OPENHOP_OPERATOR_SID", None) if service else None
                traffic = None
                if daemon.config.get("setup_completed"):
                    traffic = RadioTraffic(daemon._get_sqlite_handler())
                    resources.enter_context(traffic.observe(daemon.dispatcher))
                dispatch = EngineControl(daemon, service=service, stop=stop, traffic=traffic)
                resources.enter_context(
                    serve(Path(daemon.config_path).parent, dispatch, operator=operator)
                )
            _notify_owner()

        await daemon.run(on_ready=ready)
    return RESTART if restarting.is_set() else 0


if __name__ == "__main__":
    from repeater.main import main

    main(managed_worker=True)
