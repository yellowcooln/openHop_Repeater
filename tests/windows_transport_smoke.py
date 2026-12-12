"""Opt-in integration test for matching Repeater + Core development wheels."""

import threading
from types import SimpleNamespace

import serial
from openhop_core.hardware import protocol_constants as wire
from serial.tools import list_ports

from repeater.config import get_radio_for_board
from repeater.main import RepeaterDaemon


def test_deferred_com_port_visible_to_daemon(monkeypatch):
    # Replace only the OS device. No name, even COM128, is safe to open for real.
    missing = threading.Event()
    plugged = threading.Event()
    handles = []
    port = SimpleNamespace(device="COM128", vid=1, pid=2, serial_number="test")

    class SerialDevice:
        is_open = False
        in_waiting = 0
        port = ""

        def open(self):
            assert self.port == port.device
            if not plugged.is_set():
                missing.set()
                raise serial.SerialException("simulated absent device")
            self.is_open = True
            self.data = bytearray()
            handles.append(self)

        def close(self):
            self.is_open = False

        def write(self, frame):
            if frame[1] == wire.CMD_SET_CONFIG:
                self.data.extend(wire.build_frame(wire.CMD_CONFIG_RESP, frame[4:-2]))
            elif frame[1] == wire.CMD_STATUS_REQ:
                self.data.extend(
                    wire.build_frame(wire.CMD_STATUS_RESP, bytes(wire.STATUS_RESP_SIZE))
                )
            else:
                raise AssertionError("unexpected command")
            return len(frame)

        def read(self, count):
            chunk = bytes(self.data[:count])
            del self.data[:count]
            return chunk

    monkeypatch.setattr(serial, "Serial", SerialDevice)
    monkeypatch.setattr(list_ports, "comports", lambda: [port] if plugged.is_set() else [])
    config = {"windows_host": {}, "radio_type": "modem_usb", "modem_usb": {"port": port.device}}
    radio = get_radio_for_board(config)
    try:
        daemon = RepeaterDaemon(config, radio=radio)
        assert missing.wait(4)
        assert daemon.get_stats()["modem_disconnected"] == ["modem_usb"]
        plugged.set()
        assert radio._connected_event.wait(7)
        assert daemon.get_stats()["modem_disconnected"] == []
        assert len(handles) == 1 and handles[0].is_open
    finally:
        radio.cleanup()
    assert not handles[0].is_open and not radio._rx_thread.is_alive()
