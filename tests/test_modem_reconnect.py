"""Exercise the production transport and passive health check with a loopback peer."""

import socket
import time

from openhop_core.hardware import protocol_constants as protocol

from repeater.config import disconnected_modems, get_radio_for_board


def _frame(stream, expected):
    header = stream.read(4)
    assert len(header) == 4 and header[0] == protocol.PROTO_SYNC and header[1] == expected
    data = stream.read(int.from_bytes(header[2:], "little"))
    assert header + data + stream.read(2) == protocol.build_frame(expected, data)
    return data


def _wait_for(config, radio, expected):
    deadline = time.monotonic() + 5
    while disconnected_modems(config, radio) != expected:
        assert time.monotonic() < deadline, "modem status did not settle"
        time.sleep(0.02)


def test_deferred_tcp_handshake_disconnect_and_stop():
    with socket.socket() as peer:
        peer.bind(("127.0.0.1", 0))
        peer.settimeout(8)
        config = {
            "radio_type": "modem_tcp",
            "modem_tcp": {
                "host": "127.0.0.1",
                "port": peer.getsockname()[1],
                "connect_timeout": 0.3,
            },
        }
        # Bound, but not listening: cold boot must not block the rest of the host.
        radio = get_radio_for_board(config)
        worker = radio._rx_thread
        try:
            assert disconnected_modems(config, radio) == ["modem_tcp"]
            peer.listen(1)
            for _ in range(2):
                connection, _ = peer.accept()
                with connection, connection.makefile("rb") as stream:
                    connection.settimeout(4)
                    assert _frame(stream, protocol.CMD_PING) == b""
                    connection.sendall(protocol.build_frame(protocol.CMD_PONG))
                    settings = _frame(stream, protocol.CMD_SET_CONFIG)
                    # An accepted socket is not a configured modem.
                    assert disconnected_modems(config, radio) == ["modem_tcp"]
                    connection.sendall(protocol.build_frame(protocol.CMD_CONFIG_RESP, settings))
                    _wait_for(config, radio, [])
                    assert radio._rx_thread is worker and worker.is_alive()
                _wait_for(config, radio, ["modem_tcp"])
        finally:
            radio.cleanup()
        assert not worker.is_alive() and radio._sock is None
