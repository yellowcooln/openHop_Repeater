"""Notification area presentation. Only the engine owns the radio and history."""

from dataclasses import dataclass

_MODES = {
    "forward": ("green", "Repeater"),
    "monitor": ("yellow", "Monitor"),
    "no_tx": ("red", "No TX"),
}


@dataclass(frozen=True)
class TraySnapshot:
    """An unavailable reading must not be represented as a zero counter."""

    name: str = ""
    mode: str = ""
    link: str = ""
    traffic: tuple[int, int] | None = None
    disconnected: bool = False
    stopped: bool = False
    setup: bool = False


def presentation(status: TraySnapshot | None) -> tuple[str, str]:
    """Reserve room for the status and counters in NOTIFYICONDATAW.szTip."""
    if status is None:
        return "gray", "openHop • Status unavailable"
    if status.stopped:
        return "gray", "openHop • Stopped"
    if status.setup:
        return "gray", "openHop • Setup required"
    colour, mode = _MODES.get(status.mode, ("gray", "Mode unknown"))
    if status.disconnected:
        colour = "orange"
    counts = "unavailable"
    if status.traffic is not None:
        rx, tx = status.traffic
        counts = f"RX {rx:,}   TX {tx:,}"
    prefix = "openHop • "
    link = " ".join(status.link.split()) or "Link unknown"
    suffix = f"\n{mode} · {link}\nLast 24h   {counts}"
    name = " ".join(status.name.split()) or "Repeater"
    budget = 254 - len((prefix + suffix).encode("utf-16-le"))
    if budget < 2:
        return "gray", "openHop • Status unavailable"
    raw = name.encode("utf-16-le")
    if len(raw) > budget:
        name = raw[: budget - 2].decode("utf-16-le", errors="ignore") + "…"
    return colour, prefix + name + suffix


@dataclass(frozen=True)
class MenuItem:
    action: str
    title: str
    enabled: bool = True
    checked: bool = False
    confirm: bool = False


def menu_items(status: TraySnapshot | None, *, service: bool) -> list[MenuItem | None]:
    """Build the context menu from one snapshot. None denotes a separator."""
    running = status is not None and not status.stopped
    stopped = status is not None and status.stopped
    mode = status.mode if status and running and not status.setup else None
    target = "Service" if service else "openHop"
    return [
        MenuItem("open", "Open WebUI", enabled=running),
        None,
        MenuItem("start", f"Start {target}", enabled=stopped),
        MenuItem("stop", f"Stop {target}", enabled=running),
        MenuItem("restart", f"Restart {target}", enabled=running),
        None,
        *[
            MenuItem(
                action,
                title,
                enabled=mode in _MODES,
                checked=mode == action,
                confirm=mode == "no_tx" and action != "no_tx",
            )
            for action, (_, title) in _MODES.items()
        ],
        None,
        MenuItem("help", "Troubleshooting"),
        MenuItem("exit", "Exit Tray" if service else "Exit openHop"),
    ]
