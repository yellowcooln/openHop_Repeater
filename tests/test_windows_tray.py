"""The tray presents an owner snapshot, never a guessed host or stale counts."""

import pytest

from repeater.windows_host.tray import TraySnapshot, presentation


@pytest.mark.parametrize(
    ("mode", "icon", "caption"),
    [("forward", "green", "Repeater"), ("monitor", "yellow", "Monitor"), ("no_tx", "red", "No TX")],
)
def test_tray_effective_mode_and_physical_counts(mode, icon, caption):
    status = TraySnapshot(name="Hilltop", mode=mode, link="TCP connected", traffic=(12001, 45))
    colour, tip = presentation(status)
    assert colour == icon
    assert tip == f"openHop • Hilltop\n{caption} · TCP connected\nLast 24h   RX 12,001   TX 45"


def test_tray_distinguishes_unreachable_offline_and_stopped():
    assert presentation(None) == ("gray", "openHop • Status unavailable")
    assert presentation(TraySnapshot(stopped=True)) == ("gray", "openHop • Stopped")
    assert presentation(TraySnapshot(setup=True)) == ("gray", "openHop • Setup required")
    colour, tip = presentation(
        TraySnapshot(name="Hill", mode="no_tx", disconnected=True, link="USB disconnected")
    )
    assert colour == "orange" and "No TX · USB disconnected" in tip
    assert "unavailable" in tip and "RX 0" not in tip
    assert (
        presentation(TraySnapshot(name="Hill", mode="invalid", link="USB connected"))[0] == "gray"
    )


def test_tray_shell_budget_truncates_only_the_name():
    status = TraySnapshot(
        name="🏔" * 48 + "\nend", mode="monitor", link="TCP + USB connected", traffic=(123456789, 0)
    )
    colour, tip = presentation(status)
    assert colour == "yellow"
    assert len(tip.encode("utf-16-le")) <= 254
    assert tip.count("\n") == 2
    assert tip.endswith("Monitor · TCP + USB connected\nLast 24h   RX 123,456,789   TX 0")
    assert "…" in tip


@pytest.mark.parametrize("service", [True, False])
def test_menu_lifecycle_and_transmission_confirmation(service):
    from repeater.windows_host.tray import menu_items

    def by_action(snapshot):
        return {item.action: item for item in menu_items(snapshot, service=service) if item}

    running = by_action(TraySnapshot(mode="no_tx", disconnected=True))
    assert list(running) == [
        "open",
        "start",
        "stop",
        "restart",
        "forward",
        "monitor",
        "no_tx",
        "help",
        "exit",
    ]
    assert running["open"].enabled and not running["start"].enabled
    assert running["stop"].enabled and running["restart"].enabled
    assert running["no_tx"].checked and not running["forward"].checked
    assert running["forward"].confirm and running["monitor"].confirm
    assert not running["no_tx"].confirm
    assert running["exit"].title == ("Exit Tray" if service else "Exit openHop")
    setup = by_action(TraySnapshot(setup=True))
    assert setup["open"].enabled and not setup["forward"].enabled
    stopped = by_action(TraySnapshot(stopped=True))
    assert stopped["start"].enabled and not stopped["stop"].enabled
    assert not stopped["open"].enabled and not stopped["monitor"].enabled
    unknown = by_action(None)
    assert {key for key, item in unknown.items() if item.enabled} == {"help", "exit"}
