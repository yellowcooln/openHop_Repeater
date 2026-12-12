"""Local-only, single-instance Windows operator pipe. One small request per connection."""

import hashlib
import json
import os
import threading
import time
from contextlib import contextmanager

import pywintypes
import win32api
import win32con
import win32file
import win32pipe as pipes
import win32security as security
import winerror

# A generic write grant includes FILE_CREATE_PIPE_INSTANCE. Give clients only
# the rights needed for data, nonblocking message mode and checking the owner.
# CreateFile also needs FILE_READ_ATTRIBUTES (0x80) for a non-owner.
_CLIENT = win32con.SYNCHRONIZE | win32con.READ_CONTROL | 0x183
_MAX_REPLY = 4096
_ERRORS = (OSError, pywintypes.error, ValueError)


def current_sid() -> str:
    token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        user, _ = security.GetTokenInformation(token, security.TokenUser)
        return security.ConvertSidToStringSid(user)
    finally:
        token.Close()


def _permissions(operator):
    owner = security.ConvertStringSidToSid(current_sid())
    acl = security.ACL()
    acl.AddAccessAllowedAce(security.ACL_REVISION, win32con.GENERIC_ALL, owner)
    if operator is not None:
        sid = security.ConvertStringSidToSid(operator)
        if security.LookupAccountSid(None, sid)[2] != security.SidTypeUser:
            raise ValueError("A specific Windows operator account is required")
        acl.AddAccessAllowedAce(security.ACL_REVISION, _CLIENT, sid)
    attr = pywintypes.SECURITY_ATTRIBUTES()
    attr.bInheritHandle = False
    attr.SECURITY_DESCRIPTOR.SetSecurityDescriptorOwner(owner, False)
    attr.SECURITY_DESCRIPTOR.SetSecurityDescriptorDacl(True, acl, False)
    return attr


def installation(directory):
    path = os.path.normcase(os.path.abspath(directory))
    return "openHop-" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:32]


def _name(directory):
    return "\\\\.\\pipe\\" + installation(directory)


def _read(handle, size, stop, timeout=1.0):
    deadline = time.monotonic() + timeout
    while not stop.is_set() and time.monotonic() < deadline:
        _, available, _ = pipes.PeekNamedPipe(handle, 0)
        if available:
            error, data = win32file.ReadFile(handle, size)
            if error or not data:
                raise ValueError("Invalid control frame")
            return data
        stop.wait(0.01)
    raise TimeoutError("Local control did not respond")


def _write(handle, data):
    error, count = win32file.WriteFile(handle, data)
    if error or count != len(data):
        raise OSError("Incomplete control frame")


def _listen(handle, dispatch, stop):
    while not stop.is_set():
        try:
            result = pipes.ConnectNamedPipe(handle, None)
        except pywintypes.error as exc:
            result = exc.winerror
        if result == winerror.ERROR_PIPE_LISTENING:
            stop.wait(0.05)
            continue
        try:
            if result not in (None, 0, winerror.ERROR_PIPE_CONNECTED):
                continue
            request = _read(handle, 64, stop).decode("ascii")
            try:
                reply = json.dumps(dispatch(request)).encode("ascii")
            except Exception:  # noqa: BLE001 - never forward an exception or its input
                reply = b'{"result":"unavailable"}'
            if len(reply) <= _MAX_REPLY:
                _write(handle, reply)
                # DisconnectNamedPipe discards unread data. Wait for receipt or
                # a bounded deadline, never an unbounded FlushFileBuffers.
                _read(handle, 1, stop)
        except _ERRORS:
            pass  # broken, idle or malformed client; accept the next one
        finally:
            try:
                pipes.DisconnectNamedPipe(handle)
            except pywintypes.error:
                stop.wait(0.05)


@contextmanager
def serve(directory, dispatch, *, operator):
    handle = pipes.CreateNamedPipe(
        _name(directory),
        pipes.PIPE_ACCESS_DUPLEX | pipes.FILE_FLAG_FIRST_PIPE_INSTANCE,
        pipes.PIPE_TYPE_MESSAGE
        | pipes.PIPE_READMODE_MESSAGE
        | pipes.PIPE_NOWAIT
        | pipes.PIPE_REJECT_REMOTE_CLIENTS,
        1,
        _MAX_REPLY,
        128,
        1000,
        _permissions(operator),
    )
    stop = threading.Event()
    worker = threading.Thread(
        target=_listen, args=(handle, dispatch, stop), name="operator-pipe", daemon=True
    )
    try:
        worker.start()
        yield
    finally:
        stop.set()
        worker.join(timeout=5)
        if not worker.is_alive():
            handle.Close()


class Client:
    def __init__(self, directory, service=None):
        self.name = _name(directory)
        self.owner = (
            security.LookupAccountName(None, "NT SERVICE\\" + service)[0]
            if service
            else security.ConvertStringSidToSid(current_sid())
        )
        self.pid = None

    @contextmanager
    def connect(self):
        deadline = time.monotonic() + 1.5
        while True:
            try:
                # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, no impersonation.
                handle = win32file.CreateFile(
                    self.name, _CLIENT, 0, None, win32con.OPEN_EXISTING, 0x00110000, None
                )
                break
            except pywintypes.error as exc:
                if exc.winerror == winerror.ERROR_FILE_NOT_FOUND:
                    raise FileNotFoundError("Host is not running") from None
                if exc.winerror != winerror.ERROR_PIPE_BUSY or time.monotonic() >= deadline:
                    raise
                time.sleep(0.025)
        try:
            info = security.GetSecurityInfo(
                handle, security.SE_KERNEL_OBJECT, security.OWNER_SECURITY_INFORMATION
            )
            if info.GetSecurityDescriptorOwner() != self.owner:
                raise PermissionError("Unexpected host account")
            pipes.SetNamedPipeHandleState(
                handle, pipes.PIPE_READMODE_MESSAGE | pipes.PIPE_NOWAIT, None, None
            )
            self.pid = pipes.GetNamedPipeServerProcessId(handle)
            yield handle
        finally:
            handle.Close()

    def ask(self, command="status"):
        data = command.encode("ascii")
        if not 0 < len(data) <= 64:
            raise ValueError("Invalid command size")
        with self.connect() as handle:
            _write(handle, data)
            reply = _read(handle, _MAX_REPLY, threading.Event(), timeout=4)
            _write(handle, b".")
        return json.loads(reply)
