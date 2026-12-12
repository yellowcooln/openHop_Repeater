"""Native lifetime: one engine generation at a time, no automatic crash loop."""

import errno
import os
import signal
import subprocess
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path

from repeater.windows_host.paths import load_host_config

RESTART = 75


def supervise(args, *, service=None) -> int:
    """An explicit worker exit requests restart; EOF requests graceful stop."""
    path, _ = load_host_config(Path(args.data_dir) if args.data_dir is not None else None)
    storage = path.parent / "storage"
    storage.mkdir(mode=0o700, exist_ok=True)
    # Hold the lease across restarts. A stale file does not imply a live owner.
    with (storage / "host.lock").open("a+b") as lease:
        try:
            if os.name == "nt":
                import msvcrt

                lease.seek(0)
                msvcrt.locking(lease.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            if service is not None:
                return 1
            print("openHop Repeater is already running for this installation.")
            return 0
        return _run_generations(args, path.parent, service)


def _run_generations(args, directory: Path, service) -> int:
    command = [sys.executable]
    if service is not None or sys.flags.isolated:
        command.extend(["-I", "-B"])
    command.extend(["-m", "repeater.windows_host.worker", "--data-dir", str(directory)])
    if args.log_level:
        command.extend(["--log-level", args.log_level])
    stop = service.stop if service is not None else threading.Event()
    previous = {}

    def request_stop(*_):
        stop.set()

    try:
        for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
            if service is None and sig is not None:
                previous[sig] = signal.signal(sig, request_stop)
        while not stop.is_set():
            code = _generation(command, stop, service)
            if code != RESTART:
                return code
        return 0
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


def _generation(command, stop, service) -> int:
    # One pipe writer: closing it also stops the worker on unexpected owner exit.
    context = service.readiness() if service is not None else nullcontext(None)
    with context as ready:
        env = os.environ.copy()
        # Never let inherited desktop environment select a service operator.
        env.pop("OPENHOP_OPERATOR_SID", None)
        env.pop("OPENHOP_WORKER_READY", None)
        options = {"env": env}
        if ready is not None:
            env["OPENHOP_WORKER_READY"] = ready.name
            if service.options.operator_sid:
                env["OPENHOP_OPERATOR_SID"] = service.options.operator_sid
            options = {
                "env": env,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
        with subprocess.Popen(command, stdin=subprocess.PIPE, **options) as child:
            deadline = time.monotonic() + 60
            started = False
            while child.poll() is None:
                if stop.wait(0.1):
                    break
                if ready is not None and not started:
                    if ready.signalled():
                        service.running()
                        started = True
                    elif time.monotonic() >= deadline:
                        break
                    else:
                        service.starting()
            if child.poll() is None:
                child.stdin.close()
                try:
                    child.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                    return 1
            if ready is not None and not stop.is_set() and not started:
                return 1
            return child.returncode
