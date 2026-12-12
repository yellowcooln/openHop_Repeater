"""Host operations for the non-elevated Windows tray. No config, storage or radio access."""

import argparse
import ctypes
import os
import subprocess
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import psutil
import pywintypes
import win32con as con
import win32gui as gui
import win32service as scm

from repeater.windows_host.notification import NotificationArea
from repeater.windows_host.pipe import Client
from repeater.windows_host.tray import TraySnapshot


class OperationError(RuntimeError):
    """Only operator-readable, non-private text may pass this boundary."""


@contextmanager
def _service(name, access=0):
    manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
    try:
        service = scm.OpenService(manager, name, scm.SERVICE_QUERY_STATUS | access)
        try:
            yield service
        finally:
            scm.CloseServiceHandle(service)
    finally:
        scm.CloseServiceHandle(manager)


def _change_service(name, action):
    # Open both rights before a restart: being able to stop alone isn't sufficient.
    rights = scm.SERVICE_START if action != "stop" else 0
    if action != "start":
        rights |= scm.SERVICE_STOP
    with _service(name, rights) as service:
        if action != "start":
            scm.ControlService(service, scm.SERVICE_CONTROL_STOP)
            deadline = time.monotonic() + 70
            while scm.QueryServiceStatusEx(service)["CurrentState"] != scm.SERVICE_STOPPED:
                if time.monotonic() > deadline:
                    raise OperationError("Windows has not confirmed the service stopped.")
                time.sleep(0.25)
        if action != "stop":
            scm.StartService(service, None)


class Host:
    def __init__(self, directory: Path, service=None):
        if not directory.is_absolute():
            raise ValueError("Select an absolute data directory")
        self.directory = directory
        self.service = service
        self.client = Client(directory, service)
        self.child = None

    def status(self) -> TraySnapshot | None:
        if self.service:
            with _service(self.service) as service:
                state = scm.QueryServiceStatusEx(service)["CurrentState"]
            if state == scm.SERVICE_STOPPED:
                return TraySnapshot(stopped=True)
            if state != scm.SERVICE_RUNNING:
                return None
        try:
            result = self.client.ask()
        except FileNotFoundError:
            if self.service or (self.child and self.child.poll() is None):
                return None
            return TraySnapshot(stopped=True)
        if result.get("result") != "ok" or result.get("service") != bool(self.service):
            return None
        state = result["snapshot"]
        if state.get("traffic") is not None:
            state["traffic"] = tuple(state["traffic"])
        return TraySnapshot(**state)

    def web_address(self):
        snapshot = self.status()
        if (
            snapshot
            and not snapshot.stopped
            and any(
                c.status == "LISTEN"
                and c.laddr.port == 8000
                and c.laddr.ip == "127.0.0.1"
                and c.pid == self.client.pid
                for c in psutil.net_connections(kind="tcp")
            )
        ):
            return "http://127.0.0.1:8000/"
        raise OperationError("Cannot confirm openHop owns port 8000. No browser was opened.")

    def _wait(self, *, stopped, previous=None):
        deadline = time.monotonic() + 75
        while time.monotonic() < deadline:
            try:
                current = self.status()
            except (pywintypes.error, OSError):
                current = None  # previous generation can disappear during the read
            if current and current.stopped == stopped and (stopped or self.client.pid != previous):
                return current
            if self.child and self.child.poll() not in (None, 0) and not stopped:
                break
            time.sleep(0.25)
        raise OperationError(
            "Could not confirm the host changed state. Check port 8000 and data access in Troubleshooting."
        )

    def action(self, action, snapshot=None):
        if action == "exit":
            if self.service:
                return snapshot  # closing the tray must not stop SCM
            action = "stop"
        if action in ("monitor", "forward", "no_tx"):
            if not snapshot or not snapshot.mode or snapshot.setup or snapshot.stopped:
                raise OperationError("Refresh the tray before changing mode.")
            report = self.client.ask(f"mode:{snapshot.mode}:{action}")
            if report["result"] == "stale":
                raise OperationError("The mode changed. Check the current mode and try again.")
            if report["result"] != "applied":
                raise OperationError(
                    "The mode may have changed but could not be verified live and on disk. Check the WebUI before restarting."
                )
            return self.status()
        if action not in ("start", "stop", "restart"):
            raise OperationError("Unsupported operation.")
        current = self.status()
        if not current:
            raise OperationError("The host is changing state. Try again in a moment.")
        if (current.stopped and action == "stop") or (not current.stopped and action == "start"):
            return current
        previous = self.client.pid if action == "restart" else None
        if self.service:
            _change_service(self.service, action)
        elif action == "start":
            self.child = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-m",
                    "repeater.main",
                    "--data-dir",
                    str(self.directory),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        elif self.client.ask(action)["result"] != "accepted":
            raise OperationError("The host did not accept that operation.")
        return self._wait(stopped=action == "stop", previous=previous)


def _perform(host, action, snapshot, launch_browser):
    if action == "poll":
        return host.status()
    if action == "open":
        if ctypes.windll.shell32.IsUserAnAdmin():
            raise OperationError("Open the WebUI from your ordinary, non-elevated desktop.")
        address = host.web_address()
        try:
            launch_browser(address)
        except OSError:
            raise OperationError(f"Could not start a browser. Open {address} manually.") from None
        return host.status()
    return host.action(action, snapshot)


def run(host, icons, *, open_browser=False):
    """Run the shell on its own thread of execution; keep all IPC off the message pump."""
    pending = deque()
    next_poll = 0.0
    active = "poll"
    task = None
    last_problem = ""

    def submit(action):
        if action == "exit":
            pending.clear()
        if len(pending) < 4:
            # Carry the exact mode the operator saw through the confirmation and queue.
            pending.append((action, area.status))

    with NotificationArea(host.directory, icons, service=bool(host.service), submit=submit) as area:
        if not area.hwnd:
            return 0
        deadline = time.monotonic() + 10
        while not area.presented:
            if gui.PumpWaitingMessages() or time.monotonic() > deadline:
                gui.MessageBox(
                    area.hwnd,
                    "Explorer did not accept the tray icon. Launch openHop in your own signed-in Windows desktop.",
                    "openHop Repeater",
                    con.MB_ICONWARNING,
                )
                return 1
            time.sleep(0.25)
            area.update(None)
        if not host.service:
            submit("start")
        if open_browser:
            submit("open")
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="tray-control") as operations:
            while not area.closed and not gui.PumpWaitingMessages():
                if task and task.done():
                    try:
                        status = task.result()
                        if active == "exit":
                            return 0
                        area.update(status)
                        if status:
                            last_problem = ""
                    except (OperationError, OSError, pywintypes.error, ValueError) as exc:
                        if isinstance(exc, OperationError):
                            last_problem = str(exc)
                        elif (
                            isinstance(exc, PermissionError) or getattr(exc, "winerror", None) == 5
                        ):
                            last_problem = "Access denied. Check the Windows operator account and service permissions."
                        else:
                            last_problem = "Cannot reach the local openHop host. Check the service and try again."
                        area.update(None)
                        if active != "poll":
                            gui.MessageBox(
                                area.hwnd, last_problem, "openHop Repeater", con.MB_ICONWARNING
                            )
                    task = None
                    next_poll = time.monotonic() + 2
                if task is None and (pending or time.monotonic() >= next_poll):
                    active, snapshot = pending.popleft() if pending else ("poll", None)
                    if active == "help":
                        gui.MessageBox(
                            area.hwnd,
                            (last_problem or "Check the mode and modem in the WebUI.")
                            + "\n\nIf startup fails, check that port 8000 is free and the correct Windows account can access the data folder. Do not delete the configuration.",
                            "openHop • Troubleshooting",
                            con.MB_ICONINFORMATION,
                        )
                    elif active == "exit" and host.service:
                        return 0
                    else:
                        task = operations.submit(_perform, host, active, snapshot, os.startfile)
                time.sleep(0.05)
    return 0


def main():
    parser = argparse.ArgumentParser(description="openHop Repeater Windows tray")
    parser.add_argument(
        "--data-dir", type=Path, default=Path(os.environ["ProgramData"]) / "openHop" / "Repeater"
    )
    parser.add_argument("--icons", type=Path, required=True)
    parser.add_argument(
        "--service-name", help="Attach to this service instead of launching the desktop engine"
    )
    parser.add_argument(
        "--open", action="store_true", help="Open the WebUI after the engine is ready"
    )
    args = parser.parse_args()
    try:
        return run(Host(args.data_dir, args.service_name), args.icons, open_browser=args.open)
    except (pywintypes.error, OSError, ValueError):
        gui.MessageBox(
            0,
            "Cannot start the openHop tray. Check the installed icons, service name and operator account.",
            "openHop Repeater",
            con.MB_ICONERROR,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
