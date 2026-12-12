"""Disposable Windows VM only: run as installer-selected standard user, not admin."""

import ctypes
import hashlib
import importlib.util
import json
import os
import secrets
import socket
import sys
import time
from pathlib import Path
from urllib.request import ProxyHandler, Request, build_opener

import psutil
import pywintypes
import win32service as scm
from win32com.shell import shell, shellcon

from repeater.data_acquisition.sqlite_handler import SQLiteHandler
from repeater.windows_host.desktop import Host
from repeater.windows_host.pipe import current_sid

HTTP = build_opener(ProxyHandler({}))


def get(path, body=None, token=None):
    req = Request("http://127.0.0.1:8000" + path)
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with HTTP.open(req, timeout=5) as response:
        return json.load(response)


def main():
    if not __debug__ or not sys.flags.isolated or len(sys.argv) != 4:
        raise SystemExit("Use -I -B and the explicit development VM arguments")
    assert os.environ["COMPUTERNAME"] == "HERMESWINVM"
    assert sys.argv[1] in ("--disposable-vm", "--retained-vm")
    assert sys.argv[2] in ("service", "desktop")
    restored = sys.argv[1] == "--retained-vm"
    assert current_sid() == sys.argv[3]
    assert not ctypes.windll.shell32.IsUserAnAdmin()
    assert os.environ["USERNAME"].lower().startswith("ohsmoke")
    app = (
        Path(shell.SHGetFolderPath(0, shellcon.CSIDL_PROGRAM_FILES, 0, 0)) / "openHop Repeater Dev"
    )
    data = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_APPDATA, 0, 0)) / app.name
    runtime = app / "runtime"
    assert Path(sys.executable) == runtime / "python.exe"
    assert all(Path(p).is_relative_to(runtime) for p in sys.path)
    assert not any(importlib.util.find_spec(m) for m in ("pip", "pytest", "playwright"))
    receipt = json.loads((app / "bundle.json").read_bytes())
    for name, digest in receipt["files"].items():
        assert hashlib.sha256((app / name).read_bytes()).hexdigest() == digest, name
    print("Installed files verified:", len(receipt["files"]), "admin=False", flush=True)
    service = "OpenHopRepeaterDev" if sys.argv[2] == "service" else None
    if service:
        manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
        try:
            try:
                change = scm.OpenService(manager, service, scm.SERVICE_CHANGE_CONFIG)
            except pywintypes.error as exc:
                assert exc.winerror == 5
            else:
                scm.CloseServiceHandle(change)
                raise AssertionError("Operator must not reconfigure SCM")
        finally:
            scm.CloseServiceHandle(manager)
        try:
            (data / "config.yaml").read_bytes()
        except PermissionError:
            pass
        else:
            raise AssertionError("Service data visible to tray operator")
    host = Host(data, service)
    try:
        status = host.action("start")
        if restored:
            assert status.name == "Installed lab" and status.mode == "no_tx"
            assert not status.setup and not get("/api/needs_setup")["needs_setup"]
            assert host.web_address() == "http://127.0.0.1:8000/"
            deadline = time.monotonic() + 15
            while status.traffic is None and time.monotonic() < deadline:
                time.sleep(0.25)
                status = host.status()
            assert status.traffic == ((0, 0) if service else (7, 3))
            print("1 passed: reinstalled", sys.argv[2], "mode, setup and 24h counts", flush=True)
            return
        assert status.setup
        assert host.web_address() == "http://127.0.0.1:8000/"
        first = host.client.pid
        assert get("/api/needs_setup")["needs_setup"]
        assert [h["key"] for h in get("/api/hardware_options")["hardware"]] == [
            "modem_tcp",
            "modem_usb",
        ]
        presets = get("/api/radio_presets")["presets"]
        print("Installed wizard: TCP, USB, regional presets", len(presets), flush=True)
        with socket.socket() as offline:
            offline.bind(("127.0.0.1", 0))
            password = secrets.token_urlsafe(28)
            response = get(
                "/api/setup_wizard",
                {
                    "node_name": "Installed lab",
                    "admin_password": password,
                    "hardware_key": "modem_tcp",
                    "modem_tcp_host": "127.0.0.1",
                    "modem_tcp_port": offline.getsockname()[1],
                    "radio_preset": presets[0],
                },
            )
            assert response["success"] and response["restart_scheduled"]
            # The retiring worker can close its pipe during the read. Use the
            # tray's bounded replacement wait; do not submit the wizard twice.
            status = host._wait(stopped=False, previous=first)
            assert status.name == "Installed lab" and host.client.pid != first
            assert not get("/api/needs_setup")["needs_setup"]
            assert status.link == "TCP disconnected"
            if not service:
                assert Path(psutil.Process(host.client.pid).exe()) == runtime / "python.exe"
            credentials = {"username": "admin", "password": password, "client_id": "install-test"}

            def identity():
                token = get("/auth/login", credentials)["token"]
                return get("/api/stats", token=token)["public_key"]

            before = identity()
            assert before and host.action("no_tx", status).mode == "no_tx"
            assert host.action("restart").mode == "no_tx"
            assert identity() == before
            assert host.action("stop").stopped
            if not service:
                assert host.child.wait(timeout=15) == 0
            assert host.action("start").mode == "no_tx"
            assert identity() == before
            print("Authenticated restart and stop/start, mode and identity retained", flush=True)
    finally:
        if host.child is not None and host.child.poll() is None:
            try:
                assert host.action("stop").stopped
                assert host.child.wait(timeout=15) == 0
            finally:
                if host.child.poll() is None:
                    # This isolated supervisor belongs to this test; closing
                    # its pipe also lets a transitioning worker shut down.
                    host.child.terminate()
                    host.child.wait(timeout=15)
        elif service and not host.status().stopped:
            assert host.action("stop").stopped
    if not service:
        # Isolated history fixture only after the desktop engine has exited.
        now = int(time.time())
        db = SQLiteHandler(data / "storage")
        try:
            assert db.radio_traffic([(now - 10, 7, 3)], now=now) == (7, 3)
        finally:
            db._connect().close()
    print("1 passed: installed", sys.argv[2], flush=True)


if __name__ == "__main__":
    main()
