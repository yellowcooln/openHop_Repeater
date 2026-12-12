"""Narrow engine-owned interface for the local Windows operator, never an HTTP route."""

from dataclasses import asdict

from repeater.config import modem_links
from repeater.config_manager import OPERATING_MODES, change_operating_mode, effective_mode
from repeater.windows_host.tray import TraySnapshot


def _snapshot(daemon, traffic) -> TraySnapshot:
    config = daemon.config
    links = modem_links(config, daemon.radio)
    kinds = {kind for _, kind, _ in links}
    labels = [name for kind, name in (("modem_tcp", "TCP"), ("modem_usb", "USB")) if kind in kinds]
    down = any(connected is False for _, _, connected in links)
    unknown = any(connected is None for _, _, connected in links)
    suffix = " disconnected" if down else " unavailable" if unknown else " connected"
    link = " + ".join(labels) + suffix
    return TraySnapshot(
        name=str(config.get("repeater", {}).get("node_name", ""))[:128].replace("\x00", ""),
        mode=effective_mode(daemon),
        link=link if labels else "No modem",
        disconnected=down,
        traffic=traffic.read() if traffic is not None else None,
    )


class EngineControl:
    def __init__(self, daemon, *, service: bool, stop=None, traffic=None):
        self.traffic = traffic
        self.stop = stop
        self.daemon = daemon
        self.service = service
        self.setup = not daemon.config.get("setup_completed")

    def __call__(self, request: str) -> dict:
        if self.daemon._stop_requested or self.daemon._shutdown_started:
            return {"result": "stopping"}
        if not self.service:
            if request == "stop" and self.stop is not None:
                self.stop()
                return {"result": "accepted"}
            if request == "restart" and self.daemon.request_restart():
                return {"result": "accepted"}
        if request == "status":
            snap = TraySnapshot(setup=True) if self.setup else _snapshot(self.daemon, self.traffic)
            return {"result": "ok", "snapshot": asdict(snap), "service": self.service}
        parts = request.split(":")
        if (
            not self.setup
            and len(parts) == 3
            and parts[0] == "mode"
            and parts[2] in OPERATING_MODES
        ):
            return change_operating_mode(
                self.daemon.config, self.daemon.config_manager, parts[2], expected=parts[1]
            )
        return {"result": "denied"}
