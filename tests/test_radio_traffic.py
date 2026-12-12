"""Rolling counts of decoded receptions and confirmed sends, not UI rows."""

from repeater.data_acquisition.sqlite_handler import SQLiteHandler

NOW = 1_800_000_000
DAY = 86_400


def test_seconds_survive_restart_and_expire_in_quiet_periods(tmp_path):
    db = SQLiteHandler(tmp_path)
    assert db.radio_traffic([], now=NOW) == (0, 0)
    assert db.radio_traffic([(NOW - DAY, 3, 9), (NOW - DAY + 1, 2, 1), (NOW, 1, 0)], now=NOW) == (
        3,
        1,
    )
    # Another flush and a clean restart within the same wall-clock second.
    assert db.radio_traffic([(NOW, 0, 2)], now=NOW) == (3, 3)
    reopened = SQLiteHandler(tmp_path)
    assert reopened.radio_traffic([(NOW, 1, 1)], now=NOW) == (4, 4)
    assert reopened.radio_traffic([], now=NOW + 1) == (2, 3)
    assert reopened.radio_traffic([], now=NOW + DAY) == (0, 0)
    assert reopened._connect().execute("SELECT COUNT(*) FROM radio_traffic").fetchone()[0] == 0


def test_existing_ambiguous_history_is_unavailable_until_it_ages_out(tmp_path):
    db = SQLiteHandler(tmp_path)
    # A pre-upgrade local failure cannot be distinguished from a reception.
    assert db.store_packet({"timestamp": NOW - 3.5, "transmitted": False})
    assert db.radio_traffic([(NOW, 1, 0)], now=NOW) is None
    assert SQLiteHandler(tmp_path).radio_traffic([], now=NOW + 2) is None
    assert db.radio_traffic([], now=NOW + DAY - 4) == (1, 0)


def test_failed_batch_rolls_back_before_retry_and_future_samples_are_excluded(tmp_path):
    import sqlite3

    import pytest

    db = SQLiteHandler(tmp_path)
    with pytest.raises(sqlite3.IntegrityError):
        db.radio_traffic([(NOW, 1, 0), (NOW, -1, 4)], now=NOW)
    assert db.radio_traffic([(NOW, 1, 0), (NOW + 3, 0, 2)], now=NOW) == (1, 0)
    assert db.radio_traffic([], now=NOW + 3) == (1, 2)


def test_refresh_merges_concurrent_counts_after_failure_and_expires(tmp_path, monkeypatch):
    import time

    from repeater.data_acquisition.radio_traffic import RadioTraffic

    db = SQLiteHandler(tmp_path)
    counts = RadioTraffic(db)
    counts._refresh()
    assert counts.read() == (0, 0)
    counts._sent(None)
    with monkeypatch.context() as temporary:

        def unavailable(*args, **kwargs):
            counts._received(None, b"", {})
            raise OSError("test failure")

        temporary.setattr(db, "radio_traffic", unavailable)
        counts._refresh()
    assert counts.read() is None
    counts._refresh()
    counts._refresh()
    assert counts.read() == (1, 1)
    later = time.monotonic() + 90
    monkeypatch.setattr(time, "monotonic", lambda: later)
    assert counts.read() is None


def test_monitor_respects_disabled_storage_and_existing_owner(tmp_path):
    from types import SimpleNamespace

    from repeater.data_acquisition.radio_traffic import RadioTraffic

    for db, owner in ((None, None), (SQLiteHandler(tmp_path), object())):
        dispatcher = SimpleNamespace(packet_sent_callback=owner)
        monitor = RadioTraffic(db)
        with monitor.observe(dispatcher):
            assert monitor.read() is None
        assert dispatcher.packet_sent_callback is owner


def test_traffic_snapshot_unavailable_if_callback_is_replaced(tmp_path):
    import time

    from openhop_core.node.dispatcher import Dispatcher

    from repeater.config import NullRadio
    from repeater.data_acquisition.radio_traffic import RadioTraffic

    dispatcher = Dispatcher(NullRadio())
    monitor = RadioTraffic(SQLiteHandler(tmp_path))

    def replacement(packet):
        pass

    with monitor.observe(dispatcher):
        deadline = time.monotonic() + 3
        while monitor.read() is None and time.monotonic() < deadline:
            time.sleep(0.01)
        assert monitor.read() == (0, 0)
        dispatcher.set_packet_sent_callback(replacement)
        assert monitor.read() is None
    assert dispatcher.packet_sent_callback is replacement
    assert SQLiteHandler(tmp_path).radio_traffic([], now=int(time.time())) is None
