"""Desktop lifetime: one engine generation at a time, no automatic crash loop."""

import errno
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path

from repeater.windows_host.paths import load_host_config

RESTART = 75


def supervise(args) -> int:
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
            print("openHop Repeater is already running for this installation.")
            return 0
        return _run_generations(args, path.parent)


def _run_generations(args, directory: Path) -> int:
    command = [sys.executable, "-m", "repeater.windows_host.worker", "--data-dir", str(directory)]
    if args.log_level:
        command.extend(["--log-level", args.log_level])
    stop = threading.Event()
    previous = {}

    def request_stop(*_):
        stop.set()

    try:
        for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGBREAK", None)):
            if sig is not None:
                previous[sig] = signal.signal(sig, request_stop)
        while not stop.is_set():
            # The pipe has a single writer. Closing it also stops the worker if
            # the supervisor exits unexpectedly, including on Windows.
            with subprocess.Popen(command, stdin=subprocess.PIPE) as child:
                while child.poll() is None:
                    if stop.wait(0.1):
                        child.stdin.close()
                        break
                code = child.wait()
            if code != RESTART:
                return code
        return 0
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
