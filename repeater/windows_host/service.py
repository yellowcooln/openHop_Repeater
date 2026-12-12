"""Windows SCM adapter. Registration and data ACLs belong to the installer."""

import argparse
import threading
import time
import uuid
from contextlib import contextmanager

import servicemanager
import win32event
import win32service
import win32serviceutil


class _Ready:
    """One private session-local event per engine generation, never a port probe."""

    def __init__(self):
        self.name = rf"Local\openHop-{uuid.uuid4().hex}"
        self.handle = win32event.CreateEvent(None, True, False, self.name)

    def signalled(self) -> bool:
        return win32event.WaitForSingleObject(self.handle, 0) == win32event.WAIT_OBJECT_0


@contextmanager
def readiness_event():
    ready = _Ready()
    try:
        yield ready
    finally:
        ready.handle.Close()


class RepeaterService(win32serviceutil.ServiceFramework):
    _svc_name_ = "OpenHopRepeater"
    _svc_display_name_ = "openHop Repeater"
    readiness = staticmethod(readiness_event)
    options = None

    def __init__(self, args):
        self.stop = threading.Event()
        self._lock = threading.Lock()
        self._running = False
        self._checkpoint = 0.0
        super().__init__(args)

    def starting(self):
        with self._lock:
            # Internal engine restarts do not restart the SCM owner.
            if (
                not self._running
                and not self.stop.is_set()
                and time.monotonic() >= self._checkpoint
            ):
                self.ReportServiceStatus(win32service.SERVICE_START_PENDING, waitHint=30000)
                self._checkpoint = time.monotonic() + 3

    def running(self):
        with self._lock:
            if not self._running and not self.stop.is_set():
                self.ReportServiceStatus(win32service.SERVICE_RUNNING)
                self._running = True

    def SvcStop(self):
        with self._lock:
            self.stop.set()
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=65000)

    SvcShutdown = SvcStop

    def SvcRun(self):
        # ServiceFramework.SvcRun reports RUNNING before invoking SvcDoRun.
        # Wait for our worker to actually start CherryPy instead.
        self.starting()
        try:
            from repeater.windows_host.launcher import supervise

            result = supervise(self.options, service=self)
        except Exception as exc:  # noqa: BLE001 - sanitize all exceptions at the SCM boundary
            # Never embed config contents or credentials in the Windows event log.
            raise RuntimeError(f"openHop host failed ({type(exc).__name__})") from None
        if result or not self.stop.is_set():
            raise RuntimeError(f"openHop worker exited unexpectedly (code {result})")
        # The pywin32 dispatcher reports STOPPED after this method returns.


def main():
    parser = argparse.ArgumentParser(description="Windows service entry point (SCM only)")
    parser.add_argument("--data-dir")
    parser.add_argument("--operator-sid", help="Windows account allowed to use the local tray")
    parser.add_argument("--service-name", default=RepeaterService._svc_name_)
    parser.set_defaults(log_level=None)
    args = parser.parse_args()
    RepeaterService._svc_name_ = args.service_name
    RepeaterService.options = args
    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(RepeaterService)
    servicemanager.StartServiceCtrlDispatcher()


if __name__ == "__main__":
    main()
