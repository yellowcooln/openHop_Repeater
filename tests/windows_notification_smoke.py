"""Opt-in installed desktop tests; require Explorer, an interactive profile and ICO assets."""

import ctypes
import os
from pathlib import Path

import win32con as con
import win32gui as gui

from repeater.windows_host.notification import NotificationArea
from repeater.windows_host.tray import TraySnapshot


def test_native_notification_area(tmp_path):
    events = []
    icons = Path.cwd()
    elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
    print("Explorer-owner test, admin=", elevated, flush=True)
    if elevated and os.getenv("OPENHOP_TEST_ADMIN_SHELL") != "1":
        raise AssertionError(
            "Run in the operator desktop; admin shell smoke requires explicit opt-in"
        )
    assert gui.FindWindow("Shell_TrayWnd", None)
    with NotificationArea(tmp_path, icons, service=True, submit=events.append) as area:
        assert area.hwnd and gui.IsWindow(area.hwnd)
        for mode, expected in [("forward", "green"), ("monitor", "yellow"), ("no_tx", "red")]:
            area.update(TraySnapshot(name="West Ridge", mode=mode, link="TCP connected"))
            assert area.presented, "Explorer did not accept the tray icon for this user"
            assert area.presented[0] == expected
        with area.menu() as (popup, choices):
            assert gui.GetMenuItemCount(popup) >= 9
            for code, item in choices.items():
                flags = gui.GetMenuState(popup, code, con.MF_BYCOMMAND)
                assert bool(flags & con.MF_CHECKED) == (item.action == "no_tx")
                assert bool(flags & con.MF_GRAYED) == (item.action == "start")
        gui.SendMessage(area.hwnd, area.callback, 1, con.WM_LBUTTONDBLCLK)
        assert events == ["open"]
        area.update(TraySnapshot(mode="monitor", disconnected=True))
        assert area.presented[0] == "orange"
        area.update(TraySnapshot(stopped=True))
        assert area.presented[0] == "gray"
        hwnd = area.hwnd
        gui.Shell_NotifyIcon(gui.NIM_DELETE, (hwnd, 1))
        gui.SendMessage(hwnd, area.taskbar, 0, 0)
        assert area.presented == ("gray", "openHop • Stopped")
        area.update(TraySnapshot(setup=True))
        with NotificationArea(tmp_path, icons, service=True, submit=events.append) as second:
            assert not second.hwnd
            gui.PumpWaitingMessages()
            assert events == ["open", "open"]
    assert not gui.IsWindow(hwnd)
    print(
        "Interactive Explorer notification add/modify/re-add/delete, native menu flags, second launch OK",
        os.getpid(),
    )


def test_desktop_lifetime_and_modes(tmp_path):
    import secrets
    import time

    import pytest
    import yaml

    from repeater.config_manager import ConfigManager
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler
    from repeater.windows_host.desktop import Host, OperationError, _perform
    from repeater.windows_host.paths import load_host_config
    from repeater.windows_host.tray import presentation

    assert not ctypes.windll.shell32.IsUserAnAdmin()
    root = tmp_path / "Real tray owned node"
    path, _ = load_host_config(root)
    initial = yaml.safe_load(path.read_text(encoding="utf-8"))
    initial["repeater"]["security"]["admin_password"] = secrets.token_urlsafe(24)
    initial["setup_completed"] = True
    initial["repeater"]["mode"] = "no_tx"
    assert ConfigManager(str(path), initial).save_to_file()
    # Seed recorded counts only before launch, never as the tray or alongside a worker.
    now = int(time.time())
    db = SQLiteHandler(root / "storage")
    assert db.radio_traffic([(now - 10, 7, 3)], now=now) == (7, 3)
    db._connect().close()
    host = Host(root)

    def history():
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            status = host.status()
            if status and status.traffic is not None:
                assert status.traffic == (7, 3)
                assert "Last 24h   RX 7   TX 3" in presentation(status)[1]
                return status
            time.sleep(0.2)
        raise TimeoutError("No history from installed engine")

    assert host.status().stopped
    with pytest.raises(OperationError):
        host.web_address()
    try:
        current = host.action("start")
        first = host.client.pid
        assert current.mode == "no_tx" and current.link == "No modem"
        current = history()
        opened = []
        assert _perform(host, "open", None, opened.append) == current
        assert opened == ["http://127.0.0.1:8000/"]
        assert Host(root).status() == current
        assert host.action("monitor", current).mode == "monitor"
        assert host.client.pid == first
        assert host.action("restart").mode == "monitor"
        assert host.client.pid != first
        assert history().mode == "monitor"
        print("Loopback browser callback and recorded RX/TX verified across worker restart")
        assert host.action("stop").stopped
        assert host.action("start").mode == "monitor"
        assert host.action("exit").stopped
        print("Desktop ready, attach, live mode, restart, stop/start, exit; no modem")
    finally:
        if not host.status().stopped:
            host.action("stop")
    assert (
        yaml.safe_load(path.read_text(encoding="utf-8"))["windows_host"] == initial["windows_host"]
    )


def test_installed_app_loop(tmp_path):
    import subprocess
    import sys
    import time

    import psutil

    from repeater.windows_host.pipe import Client, installation

    if ctypes.windll.shell32.IsUserAnAdmin() and os.getenv("OPENHOP_TEST_ADMIN_SHELL") != "1":
        raise AssertionError(
            "Run in the operator desktop; admin shell smoke requires explicit opt-in"
        )
    root = tmp_path / "Tray app"
    client = Client(root)
    name = installation(root) + "-tray"
    command = [
        sys.executable,
        "-I",
        "-B",
        "-m",
        "repeater.windows_host.desktop",
        "--icons",
        str(Path.cwd()),
        "--data-dir",
        str(root),
    ]
    with subprocess.Popen(command) as tray:
        try:
            deadline = time.monotonic() + 65
            while time.monotonic() < deadline:
                assert tray.poll() is None
                hwnd = gui.FindWindow(name, None)
                if hwnd:
                    try:
                        if client.ask()["snapshot"]["setup"]:
                            break
                    except FileNotFoundError:
                        pass
                time.sleep(0.15)
            else:
                raise TimeoutError("Tray did not launch host")
            worker = psutil.Process(client.pid)
            assert tray.pid in [p.pid for p in worker.parents()]
            gui.PostMessage(hwnd, con.WM_CLOSE, 0, 0)
            assert tray.wait(timeout=65) == 0
            assert not gui.IsWindow(hwnd) and not worker.is_running()
            print(
                "Real tray process startup, first-run readiness and WM_CLOSE stopped the owned desktop engine"
            )
        finally:
            if tray.poll() is None:
                tray.terminate()
                tray.wait(timeout=10)
                try:
                    client.ask("stop")
                except FileNotFoundError:
                    pass
