"""Opt-in native pywin32 checks; no modem, SCM changes or elevation."""

import os
import time

import pytest

from repeater.windows_host import pipe


def test_local_operator_only(tmp_path):
    import pywintypes
    import win32pipe
    import win32security as sec

    seen = []

    def echo(request):
        seen.append(request)
        return {"result": "ok", "reply": request}

    with pipe.serve(tmp_path, echo, operator=None):
        client = pipe.Client(tmp_path)
        assert client.ask("status") == {"result": "ok", "reply": "status"}
        assert client.pid == os.getpid()
        assert client.ask("mode:forward:no_tx")["result"] == "ok"
        with pytest.raises((pywintypes.error, OSError)), pipe.serve(tmp_path, echo, operator=None):
            pytest.fail("duplicate server")
        with client.connect() as channel:
            assert win32pipe.GetNamedPipeServerProcessId(channel) == os.getpid()
            desc = sec.GetSecurityInfo(channel, sec.SE_KERNEL_OBJECT, sec.DACL_SECURITY_INFORMATION)
            acl = desc.GetSecurityDescriptorDacl()
            assert acl and {
                sec.ConvertSidToStringSid(acl.GetAce(i)[-1]) for i in range(acl.GetAceCount())
            } == {pipe.current_sid()}
            time.sleep(1.3)  # an idle client cannot hold up subsequent calls
        assert client.ask("status")["result"] == "ok"
        with pytest.raises(ValueError):
            client.ask("a" * 65)
        wrong = pipe.Client(tmp_path, service="EventLog")
        with pytest.raises((PermissionError, pywintypes.error)):
            wrong.ask("restart")
        assert seen == ["status", "mode:forward:no_tx", "status"]
    with pytest.raises(FileNotFoundError):
        client.ask("status")


def test_reject_group_as_operator(tmp_path):
    with pytest.raises(ValueError), pipe.serve(tmp_path, lambda _: {}, operator="S-1-1-0"):
        pytest.fail("Everyone must not be permitted")


def test_installed_worker_owns_pipe(tmp_path):
    import subprocess
    import sys

    import psutil
    from test_windows_lifecycle import running_host

    root = tmp_path / "owned pipe"
    client = pipe.Client(root)
    with running_host(root, tmp_path):
        # HTTP can answer /api/needs_setup before CherryPy.start returns to
        # the worker's on_ready callback. Wait for pipe creation separately.
        deadline = time.monotonic() + 10
        while True:
            try:
                reply = client.ask()
                break
            except FileNotFoundError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        assert reply["snapshot"]["setup"] and not reply["service"]
        assert client.ask("mode:forward:monitor")["result"] == "denied"
        first = client.pid
        assert any(
            c.status == "LISTEN" and c.laddr.port == 8000 and c.pid == first
            for c in psutil.net_connections(kind="tcp")
        )
        assert (
            subprocess.run(
                [sys.executable, "-m", "repeater.main", "--data-dir", str(root)],
                check=False,
                timeout=20,
            ).returncode
            == 0
        )
        assert client.ask() == reply and client.pid == first
        print(
            "Worker owns port and pipe; second launch preserved worker; setup mode changes denied"
        )
