"""Supported modem transports for the native host. Never probe the modem here."""

import re

TRANSPORTS = ("modem_tcp", "modem_usb")


def hardware_options(settings: dict) -> dict:
    options = {key: settings[key].copy() for key in TRANSPORTS if key in settings}
    if "modem_tcp" in options:
        options["modem_tcp"]["description"] = (
            "Connect over Wi-Fi or Ethernet using a TCP host and port."
        )
    if "modem_usb" in options:
        options["modem_usb"]["serial_port_format"] = "COM"
        options["modem_usb"]["description"] = (
            "Connect a USB serial modem using its Windows COM port."
        )
    return options


def validate_setup(transport: str, data: dict) -> str | None:
    if transport == "modem_usb":
        port = data.get("modem_usb_port") or data.get("pymc_usb_port") or ""
        if not isinstance(port, str) or not re.fullmatch(
            r"COM[1-9][0-9]*", port.strip(), re.IGNORECASE
        ):
            return "Select or enter the modem's Windows COM port."
    elif transport == "modem_tcp":
        host = data.get("modem_tcp_host") or data.get("pymc_tcp_host") or ""
        if (
            not isinstance(host, str)
            or not host.strip()
            or host.strip() == "REPLACE_WITH_MODEM_HOST"
        ):
            return "Enter the TCP modem hostname or IP address."
        number = str(data.get("modem_tcp_port", data.get("pymc_tcp_port", 5055)))
        if not re.fullmatch(r"[0-9]{1,5}", number) or not 1 <= int(number) <= 65535:
            return "Enter a TCP port between 1 and 65535."
    else:
        return "Windows supports openHop TCP and USB serial modems only."
    return None


def validate_radios(config: dict) -> None:
    """Check effective per-board settings before restore or any device access."""
    from repeater.config import _merge_radio_entry

    entries = config.get("radios") or []
    boards = [_merge_radio_entry(config, entry) for entry in entries] or [config]
    for board in boards:
        transport = str(board.get("radio_type") or "none").lower().strip()
        if transport in ("none", "null", "disabled", "off", "no_radio"):
            continue
        section = board.get(transport) or {}
        if not isinstance(section, dict):
            raise ValueError("Invalid Windows modem settings")  # noqa: TRY004 - config error
        error = validate_setup(transport, {f"{transport}_{k}": v for k, v in section.items()})
        if error:
            raise ValueError(error)
