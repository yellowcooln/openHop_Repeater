"""Opt-in admin acceptance on a disposable Windows VM; never installs at boot.

Run using the isolated installed development interpreter in Program Files.
Refuses occupied targets, contacts loopback only and removes its own SCM entry.
"""

import json
import os
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

import psutil
import win32service as scm
import yaml

from repeater.windows_host.desktop import Host
from repeater.windows_host.pipe import Client, current_sid

NAME = "OpenHopDevHost"
ACCOUNT = "NT SERVICE\\" + NAME
DATA = Path(os.environ["ProgramData"]) / "openHop-Dev-Host"
ADDRESS = ("127.0.0.1", 8000)
HTTP = build_opener(ProxyHandler({}))


def get(path, body=None, token=None):
    req = Request("http://127.0.0.1:8000" + path)
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with HTTP.open(req, timeout=4) as response:
        return json.load(response)


def wait(service, target, timeout=75):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = scm.QueryServiceStatusEx(service)
        if status["CurrentState"] == target:
            return status
        if target == scm.SERVICE_RUNNING and status["CurrentState"] == scm.SERVICE_STOPPED:
            raise RuntimeError(f"Service exited during startup: {status['Win32ExitCode']}")
        time.sleep(0.2)
    raise TimeoutError(f"Service did not reach {target}")


def listener():
    owners = [
        c
        for c in psutil.net_connections(kind="tcp")
        if c.status == "LISTEN" and c.laddr.port == 8000
    ]
    if not owners:
        return None
    assert len(owners) == 1 and tuple(owners[0].laddr) == ADDRESS
    return psutil.Process(owners[0].pid)


def assert_owner(service, process):
    status = scm.QueryServiceStatusEx(service)
    assert status["CurrentState"] == scm.SERVICE_RUNNING
    assert status["ProcessId"] in [p.pid for p in process.parents()]
    assert process.username().casefold() == ACCOUNT.casefold()


def stop(service):
    assert Host(DATA, NAME).action("stop").stopped
    stopped = wait(service, scm.SERVICE_STOPPED)
    assert stopped["Win32ExitCode"] == 0 and listener() is None
    dbs = list((DATA / "storage").rglob("*.db"))
    assert dbs
    for database in dbs:
        # Even mode=ro can create WAL/SHM sidecars owned by this elevated
        # test account. The service only has OWNER RIGHTS in its storage
        # directory. Inspect a private stopped snapshot, including pending WAL
        # frames; let SQLite rebuild the transient WAL index on the copy.
        with tempfile.TemporaryDirectory() as folder:
            snapshot = Path(folder) / database.name
            shutil.copyfile(database, snapshot)
            wal = database.with_name(database.name + "-wal")
            if wal.exists():
                shutil.copyfile(wal, snapshot.with_name(wal.name))
            connection = sqlite3.connect(snapshot)
            try:
                assert connection.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            finally:
                connection.close()
    print("SCM stopped cleanly; listener released; SQLite quick_check OK", flush=True)


def exercise(service):
    scm.StartService(service, None)
    first = wait(service, scm.SERVICE_RUNNING)
    worker = listener()
    assert_owner(service, worker)
    assert get("/api/needs_setup")["needs_setup"]
    client = Client(DATA, NAME)
    host = Host(DATA, NAME)
    assert client.ask()["snapshot"]["setup"] and client.pid == worker.pid
    assert client.ask("stop")["result"] == "denied"
    assert client.ask("restart")["result"] == "denied"
    assert client.ask("mode:forward:monitor")["result"] == "denied"
    path = DATA / "config.yaml"
    public = yaml.safe_load(path.read_text(encoding="utf-8"))["windows_host"]["public_key"]
    print("Fresh setup ready under dedicated service account on loopback", flush=True)
    with socket.socket() as absent:
        absent.bind(("127.0.0.1", 0))
        password = secrets.token_urlsafe(32)
        credentials = {"username": "admin", "password": password, "client_id": "scm-smoke"}
        result = get(
            "/api/setup_wizard",
            {
                "node_name": "Windows Service Lab",
                "admin_password": password,
                "hardware_key": "modem_tcp",
                "modem_tcp_host": "127.0.0.1",
                "modem_tcp_port": absent.getsockname()[1],
                "radio_preset": get("/api/radio_presets")["presets"][0],
            },
        )
        assert result["success"] and result["restart_scheduled"]
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            current = listener()
            if current is not None and current != worker:
                assert_owner(service, current)
                try:
                    if not get("/api/needs_setup")["needs_setup"]:
                        break
                except (URLError, ConnectionError):
                    pass
            time.sleep(0.3)
        else:
            raise TimeoutError("No replacement engine after setup")
        assert scm.QueryServiceStatusEx(service)["ProcessId"] == first["ProcessId"]
        for cycle in range(2):
            if cycle:
                assert host.status().stopped
                assert host.action("start").mode == "monitor"
                wait(service, scm.SERVICE_RUNNING)
            assert_owner(service, listener())
            assert not get("/api/needs_setup")["needs_setup"]
            token = get("/auth/login", credentials)["token"]
            stats = get("/api/stats", token=token)
            snapshot = client.ask()["snapshot"]
            assert client.pid == listener().pid and snapshot["link"] == "TCP disconnected"
            assert snapshot["name"] == "Windows Service Lab"
            deadline = time.monotonic() + 12
            while snapshot["traffic"] is None and time.monotonic() < deadline:
                time.sleep(0.2)
                snapshot = client.ask()["snapshot"]
            assert snapshot["traffic"] == [0, 0]
            print("Dedicated service reported empty history over local IPC", flush=True)
            if not cycle:
                generation = client.pid
                assert get("/api/set_mode", {"mode": "no_tx"}, token=token)["persisted"]
                assert client.ask()["snapshot"]["mode"] == "no_tx"
                assert client.ask("mode:forward:monitor")["result"] == "stale"
                assert client.ask("mode:no_tx:monitor")["result"] == "applied"
                assert generation == client.pid == listener().pid
                assert (
                    yaml.safe_load(path.read_text(encoding="utf-8"))["repeater"]["mode"]
                    == "monitor"
                )
                print(
                    "Live WebUI to pipe readback, stale request denied, Monitor saved without restart",
                    flush=True,
                )
            else:
                assert snapshot["mode"] == "monitor"
                assert host.web_address() == "http://127.0.0.1:8000/"
                assert host.action("exit", host.status()).mode == "monitor"
                assert listener().pid == client.pid
                assert host.action("restart").mode == "monitor"
                assert listener().pid != client.pid
                assert_owner(service, listener())
                assert (
                    get("/api/stats", token=get("/auth/login", credentials)["token"])["public_key"]
                    == public
                )
                print(
                    "Tray service start, exit without stop, SCM restart and retained mode OK",
                    flush=True,
                )
            assert stats["public_key"] == public
            assert stats["modem_disconnected"] == ["modem_tcp"]
            assert (
                yaml.safe_load(path.read_text(encoding="utf-8"))["repeater"]["node_name"]
                == "Windows Service Lab"
            )
            print("Authenticated after restart; same identity and name; modem offline", flush=True)
            stop(service)


def main():
    if not __debug__ or sys.argv[1:] != ["--disposable-vm"] or not sys.flags.isolated:
        raise SystemExit("Require isolated Python and --disposable-vm")
    if not Path(sys.executable).is_relative_to(Path(os.environ["ProgramFiles"])):
        raise SystemExit("Service runtime must be in Program Files")
    if DATA.exists() or listener() is not None:
        raise SystemExit("Refusing occupied test resources")
    command = subprocess.list2cmdline(
        [
            sys.executable,
            "-I",
            "-B",
            "-m",
            "repeater.windows_host.service",
            "--data-dir",
            str(DATA),
            "--service-name",
            NAME,
            "--operator-sid",
            current_sid(),
        ]
    )
    manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CREATE_SERVICE)
    try:
        service = scm.CreateService(
            manager,
            NAME,
            "openHop disposable development smoke",
            scm.SERVICE_ALL_ACCESS,
            scm.SERVICE_WIN32_OWN_PROCESS,
            scm.SERVICE_DEMAND_START,
            scm.SERVICE_ERROR_NORMAL,
            command,
            None,
            0,
            None,
            ACCOUNT,
            None,
        )
        created = False
        try:
            DATA.mkdir(mode=0o700)
            created = True
            subprocess.run(
                [
                    str(Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"),
                    str(DATA),
                    "/grant",
                    ACCOUNT + ":(OI)(CI)M",
                ],
                check=True,
            )
            # A port owner is not evidence this service started. Check that it
            # survives the collision and can be released for a normal launch.
            with socket.socket() as occupied:
                occupied.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                occupied.bind(ADDRESS)
                occupied.listen(1)
                scm.StartService(service, None)
                deadline = time.monotonic() + 75
                while time.monotonic() < deadline:
                    status = scm.QueryServiceStatusEx(service)
                    assert status["CurrentState"] != scm.SERVICE_RUNNING
                    if status["CurrentState"] == scm.SERVICE_STOPPED:
                        assert status["Win32ExitCode"] != 0
                        break
                    time.sleep(0.1)
                else:
                    raise TimeoutError("Port conflict was not reported to SCM")
                assert listener().pid == os.getpid()
                print("Occupied port: failed start, original listener untouched", flush=True)
            exercise(service)
        finally:
            try:
                state = scm.QueryServiceStatusEx(service)["CurrentState"]
                if state == scm.SERVICE_RUNNING:
                    scm.ControlService(service, scm.SERVICE_CONTROL_STOP)
                wait(service, scm.SERVICE_STOPPED)
                scm.DeleteService(service)
                if created and listener() is None:
                    shutil.rmtree(DATA)
            finally:
                scm.CloseServiceHandle(service)
    finally:
        scm.CloseServiceHandle(manager)
    print("Temporary service and data removed", flush=True)


if __name__ == "__main__":
    main()
