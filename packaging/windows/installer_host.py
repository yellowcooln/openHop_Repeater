"""Installer-only administrative adapter for the isolated development build."""

import argparse
import hashlib
import os
import re
import socket
import stat
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

if sys.platform == "win32":
    import winreg

    import psutil
    import pywintypes
    import win32con as con
    import win32file
    import win32security as security
    import win32service as scm
    import win32ts
    import winerror
    from win32com.shell import shell, shellcon

NAME = "OpenHopRepeaterDev"
ACCOUNT = "NT SERVICE\\" + NAME
APP = Path(__file__).resolve().parent
if sys.platform == "win32":
    DATA = (
        Path(shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_APPDATA, 0, 0)) / "openHop Repeater Dev"
    )


RECEIPT = r"SOFTWARE\openHop\RepeaterDev"


def state_stamp(root, sid, service):
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or not info.st_ino
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("Expected the original private data directory")
    return f"v1:{info.st_dev}:{info.st_ino}:{sid}:{'service' if service else 'desktop'}"


def verify_retained(root, record, sid, service):
    if record != state_stamp(root, sid, service):
        raise ValueError("This is not the original directory, operator or installation mode")
    # Only the engine may read and validate node contents. Never cause a
    # missing node to be initialized as a replacement during reinstallation.
    for child, expected in ((root / "config.yaml", stat.S_ISREG), (root / "storage", stat.S_ISDIR)):
        if not child.exists():
            raise ValueError("Missing retained state")
        info = child.lstat()
        if (
            not expected(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Unexpected retained state link or file type")


def prepare_state(owner, operator, service, restore, *, check=False):
    # Machine-owned receipt, never a preference supplied by the data directory.
    # This first reinstall path deliberately permits only the same exact bundle.
    sid = security.ConvertSidToStringSid(operator)
    digest = hashlib.sha256((APP / "bundle.json").read_bytes()).hexdigest()
    if restore:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RECEIPT) as key:
            stamp, kind = winreg.QueryValueEx(key, "State")
        if kind != winreg.REG_SZ or not stamp.startswith(digest + ":"):
            raise ValueError("Use the original installer for this node")
        verify_retained(DATA, stamp[len(digest) + 1 :], sid, service)
        return
    if check:
        if DATA.exists() or DATA.is_symlink():
            raise ValueError("Unexpected existing directory")
        return
    with winreg.CreateKeyEx(
        winreg.HKEY_LOCAL_MACHINE, RECEIPT, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
    ) as key:
        try:
            winreg.QueryValueEx(key, "State")
        except FileNotFoundError:
            pass
        else:
            raise ValueError("Retained node registration exists")
        new_state(owner)
        stamp = digest + ":" + state_stamp(DATA, sid, service)
        winreg.SetValueEx(key, "State", 0, winreg.REG_SZ, stamp)


def service_command(executable, directory, sid):
    return subprocess.list2cmdline(
        [
            str(executable),
            "-I",
            "-B",
            "-m",
            "repeater.windows_host.service",
            "--data-dir",
            str(directory),
            "--service-name",
            NAME,
            "--operator-sid",
            sid,
        ]
    )


def owns_command(command, executable, directory):
    sid = command.rsplit(" ", 1)[-1]
    return bool(re.fullmatch(r"S-1-\d+(?:-\d+)+", sid)) and command == service_command(
        executable, directory, sid
    )


def operator_sid(requested):
    # An over-the-shoulder elevation must not select the approving administrator.
    if requested == "interactive":

        def session(field):
            return win32ts.WTSQuerySessionInformation(
                win32ts.WTS_CURRENT_SERVER_HANDLE, win32ts.WTS_CURRENT_SESSION, field
            )

        user = session(win32ts.WTSUserName)
        domain = session(win32ts.WTSDomainName)
        if not user or not domain:
            raise ValueError("No interactive operator")
        sid = security.LookupAccountName(None, domain + "\\" + user)[0]
    else:
        sid = security.ConvertStringSidToSid(requested)
    if security.LookupAccountSid(None, sid)[2] != security.SidTypeUser:
        raise ValueError("Expected one Windows user")
    return sid


def new_state(owner):
    # Supply the protected DACL at creation, not in a second operation. Never
    # take ownership of a pre-existing directory or import it into a service.
    sid = security.ConvertSidToStringSid(owner)
    acl = f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{sid})"
    attr = pywintypes.SECURITY_ATTRIBUTES()
    attr.SECURITY_DESCRIPTOR = security.ConvertStringSecurityDescriptorToSecurityDescriptor(
        acl, security.SDDL_REVISION_1
    )
    win32file.CreateDirectory(str(DATA), attr)


@contextmanager
def manager(rights):
    handle = scm.OpenSCManager(None, None, rights)
    try:
        yield handle
    finally:
        scm.CloseServiceHandle(handle)


def grant_controls(service, operator):
    info = security.DACL_SECURITY_INFORMATION
    sd = scm.QueryServiceObjectSecurity(service, info)
    acl = sd.GetSecurityDescriptorDacl()
    rights = scm.SERVICE_QUERY_STATUS | scm.SERVICE_START | scm.SERVICE_STOP
    acl.AddAccessAllowedAce(security.ACL_REVISION, rights, operator)
    sd.SetSecurityDescriptorDacl(True, acl, False)
    scm.SetServiceObjectSecurity(service, info, sd)


def stop(service):
    deadline = time.monotonic() + 85
    requested = False
    while time.monotonic() < deadline:
        state = scm.QueryServiceStatusEx(service)["CurrentState"]
        if state == scm.SERVICE_STOPPED:
            return
        if state == scm.SERVICE_RUNNING and not requested:
            scm.ControlService(service, scm.SERVICE_CONTROL_STOP)
            requested = True
        time.sleep(0.25)
    raise TimeoutError("Service did not stop")


def install(operator, service_mode, restore, *, check=False):
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind(("127.0.0.1", 8000))
    if check:
        with manager(scm.SC_MANAGER_CONNECT) as database:
            try:
                existing = scm.OpenService(database, NAME, scm.SERVICE_QUERY_STATUS)
            except pywintypes.error as exc:
                if exc.winerror != winerror.ERROR_SERVICE_DOES_NOT_EXIST:
                    raise
            else:
                scm.CloseServiceHandle(existing)
                raise ValueError("Service name already in use")
        prepare_state(None, operator, service_mode, restore, check=True)
        return
    if not service_mode:
        prepare_state(operator, operator, False, restore)
        return
    command = service_command(sys.executable, DATA, security.ConvertSidToStringSid(operator))
    with manager(scm.SC_MANAGER_CREATE_SERVICE) as database:
        service = scm.CreateService(
            database,
            NAME,
            "openHop Repeater (Development)",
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
        try:
            prepare_state(security.LookupAccountName(None, ACCOUNT)[0], operator, True, restore)
            grant_controls(service, operator)
            scm.StartService(service, None)
            deadline = time.monotonic() + 80
            while time.monotonic() < deadline:
                state = scm.QueryServiceStatusEx(service)["CurrentState"]
                if state == scm.SERVICE_RUNNING:
                    break
                if state == scm.SERVICE_STOPPED:
                    raise RuntimeError("Service failed to start")
                time.sleep(0.25)
            else:
                raise TimeoutError("Service not ready")
            # Only enable automatic startup after this generation reported ready.
            scm.ChangeServiceConfig(
                service,
                scm.SERVICE_NO_CHANGE,
                scm.SERVICE_AUTO_START,
                scm.SERVICE_NO_CHANGE,
                None,
                None,
                0,
                None,
                None,
                None,
                None,
            )
        except BaseException:
            stop(service)
            scm.DeleteService(service)
            raise
        finally:
            scm.CloseServiceHandle(service)


def remove():
    # Do not remove a foreign service or leave a tray that can start a host
    # while the uninstaller is deleting its runtime.
    for process in psutil.process_iter(["exe"]):
        exe = process.info["exe"]
        if (
            exe
            and Path(exe).parent == APP / "runtime"
            and "repeater.windows_host.desktop" in process.cmdline()
        ):
            raise RuntimeError("Exit the tray first")
    with manager(scm.SC_MANAGER_CONNECT) as database:
        try:
            service = scm.OpenService(
                database,
                NAME,
                scm.SERVICE_QUERY_CONFIG | scm.SERVICE_QUERY_STATUS | scm.SERVICE_STOP | con.DELETE,
            )
        except pywintypes.error as exc:
            if exc.winerror != winerror.ERROR_SERVICE_DOES_NOT_EXIST:
                raise
        else:
            try:
                cfg = scm.QueryServiceConfig(service)
                if (
                    not owns_command(cfg[3], sys.executable, DATA)
                    or cfg[7].casefold() != ACCOUNT.casefold()
                ):
                    raise RuntimeError("Service ownership mismatch")
                stop(service)
                scm.DeleteService(service)
            finally:
                scm.CloseServiceHandle(service)
    for process in psutil.process_iter(["exe"]):
        exe = process.info["exe"]
        if exe and Path(exe).parent == APP / "runtime" and process.pid != os.getpid():
            raise RuntimeError("Runtime still in use")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["desktop", "service", "remove"])
    parser.add_argument("--operator", default="interactive")
    parser.add_argument("--restore", action="store_true")
    parser.add_argument("--check", action="store_true")
    options = parser.parse_args()
    if not sys.flags.isolated or Path(sys.executable) != APP / "runtime" / "python.exe":
        raise RuntimeError("Run only from this installer")
    if options.action == "remove":
        if options.check or options.restore:
            parser.error("Invalid removal request")
        remove()
    else:
        install(
            operator_sid(options.operator),
            options.action == "service",
            options.restore,
            check=options.check,
        )


if __name__ == "__main__":
    main()
