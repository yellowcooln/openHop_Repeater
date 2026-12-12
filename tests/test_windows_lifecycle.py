"""End-to-end no-radio smoke for the installed host or local checkout."""

import json
import os
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

import pytest
import yaml
from ws4py.client.threadedclient import WebSocketClient

from repeater.config_manager import ConfigManager

# Simulate loss of Internet for the child only, without changing guest routes
# or the machine firewall. Exercise the actual entry point and loopback TCP.
_OFFLINE = """
import runpy, sys

def local_only(event, args):
    if event in {"socket.connect", "socket.bind", "socket.sendto"}:
        address = args[1]
        if isinstance(address, tuple) and address[0] not in ("127.0.0.1", "::1", "localhost"):
            raise OSError("loopback only")
    if event in {"socket.getaddrinfo", "socket.gethostbyname"}:
        if args[0] not in ("127.0.0.1", "::1", "localhost", None):
            raise OSError("offline")

sys.addaudithook(local_only)
runpy.run_module("repeater.main", run_name="__main__")
"""


@contextmanager
def running_host(root, cwd):
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", 8000)) == 0:
            if root.exists():
                pytest.fail("listener did not close on shutdown")
            pytest.skip("host smoke requires unused loopback port 8000")
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    log = cwd / "daemon.log"
    with log.open("w", encoding="utf-8") as output:
        child = subprocess.Popen(
            [sys.executable, "-c", _OFFLINE, "--data-dir", str(root)],
            stdout=output,
            stderr=subprocess.STDOUT,
            cwd=cwd,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
        )
    opener = build_opener(ProxyHandler({}))

    def get(path, body=None, token=None):
        request = Request("http://127.0.0.1:8000" + path)
        if body is not None:
            request.data = json.dumps(body).encode()
            request.add_header("Content-Type", "application/json")
        if token:
            request.add_header("Authorization", f"Bearer {token}")
        with opener.open(request, timeout=5) as response:
            return response.read()

    try:
        deadline = time.monotonic() + 45
        while child.poll() is None and time.monotonic() < deadline:
            try:
                status = json.loads(get("/api/needs_setup"))
                break
            except URLError:
                time.sleep(0.15)
        else:
            pytest.fail(f"Daemon did not start (exit {child.poll()}); inspect {log}")
        assert child.poll() is None
        yield get, status
        child.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
        assert child.wait(timeout=20) == 0
        messages = log.read_text(encoding="utf-8", errors="replace")
        assert "Shutdown: services stopped" in messages
        assert "Shutdown did not complete" not in messages
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=10)


def test_offline_host_restart(tmp_path):
    root = tmp_path / "Windows node data"
    path = root / "config.yaml"
    with running_host(root, tmp_path) as (get, status):
        assert status["needs_setup"] is True
        assert b"/assets/" in get("/")
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        fingerprint = data["windows_host"]["public_key"]
    db = root / "storage" / "repeater.db"
    assert db.is_file()
    db.rename(db.with_suffix(".closed")).rename(db)
    connection = sqlite3.connect(db)
    try:
        assert connection.execute("pragma quick_check").fetchone() == ("ok",)
    finally:
        connection.close()
    data["web"] = {"site_name": "West Ridge"}
    assert ConfigManager(str(path), data).save_to_file()
    with running_host(root, tmp_path) as (get, status):
        assert status["needs_setup"] is True
        assert json.loads(get("/api/site_info"))["site_name"] == "West Ridge"
        assert (
            yaml.safe_load(path.read_text(encoding="utf-8"))["windows_host"]["public_key"]
            == fingerprint
        )


def test_provisioned_without_radio(tmp_path):
    from repeater.windows_host.paths import load_host_config

    root = tmp_path / "Provisioned node"
    path, _ = load_host_config(root)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["setup_completed"] = True
    password = secrets.token_urlsafe(24)
    data["repeater"]["security"]["admin_password"] = password
    assert ConfigManager(str(path), data).save_to_file()
    with running_host(root, tmp_path) as (get, status):
        assert not status["needs_setup"]
        with pytest.raises(HTTPError) as denied:
            get("/api/stats")
        assert denied.value.code == 401
        with pytest.raises(HTTPError) as closed:
            get("/api/setup_wizard", {})
        assert closed.value.code == 403
        credentials = {"username": "admin", "password": password, "client_id": "smoke"}
        token = json.loads(get("/auth/login", credentials))["token"]
        stats = json.loads(get("/api/stats", token=token))
        assert stats["public_key"] == data["windows_host"]["public_key"]
        assert stats["radio_type"] is None
        received = threading.Event()

        class Client(WebSocketClient):
            def ponged(self, pong):
                if pong.data == b"smoke":
                    received.set()

        client = Client(f"ws://127.0.0.1:8000/ws/packets?client_id=smoke&token={token}")
        assert client.sock is not None
        client.sock.settimeout(5)
        client.connect()
        try:
            client.ping(b"smoke")
            assert received.wait(5)
        finally:
            client.close()
