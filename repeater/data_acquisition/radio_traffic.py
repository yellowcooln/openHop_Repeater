"""Rolling counts at Core's decoded RX and confirmed radio TX boundaries."""

import logging
import sqlite3
import threading
import time
from contextlib import contextmanager

logger = logging.getLogger(__name__)


class RadioTraffic:
    """Observe a single dispatcher generation without blocking it on storage."""

    INTERVAL = 5

    def __init__(self, db):
        self._db = db
        self._lock = threading.Lock()
        self._pending: dict[int, list[int]] = {}
        self._cached = None
        self._source = None
        self._retry: list[tuple[int, int, int]] = []
        self._failed = False
        self._started = time.time()

    def _increment(self, direction: int) -> None:
        second = int(time.time())
        with self._lock:
            self._pending.setdefault(second, [0, 0])[direction] += 1

    def _received(self, packet, data, analysis):
        self._increment(0)

    def _sent(self, packet):
        self._increment(1)

    def _lost_source(self):
        if self._source is None:
            return False
        dispatcher, sent = self._source
        return dispatcher.packet_sent_callback is not sent

    def _refresh(self):
        with self._lock:
            batch, self._pending = self._pending, {}
        now = int(time.time())
        # Only the writer touches retries. Never hold the RX lock while
        # merging a backlog after storage was unavailable for hours.
        for second, rx, tx in self._retry:
            if now - 86_400 < second <= now:
                slot = batch.setdefault(second, [0, 0])
                slot[0] += rx
                slot[1] += tx
        samples = [(second, rx, tx) for second, (rx, tx) in batch.items()]
        try:
            counts = self._db.radio_traffic(
                samples, now=now, started_at=self._started, incomplete=self._lost_source()
            )
        except (OSError, sqlite3.Error):
            # The transaction rolls back the whole batch, including on failed commit.
            with self._lock:
                self._cached = None
            self._retry = samples
            if not self._failed:
                logger.warning("Radio traffic history unavailable")
            self._failed = True
        else:
            self._retry = []
            self._failed = False
            with self._lock:
                self._cached = (now, time.monotonic(), counts)

    def read(self) -> tuple[int, int] | None:
        """Never query SQLite on the operator or receive path."""
        with self._lock:
            if self._cached is None or self._lost_source():
                return None
            wall, tick, counts = self._cached
        if (
            0 <= time.time() - wall < 3 * self.INTERVAL
            and time.monotonic() - tick < 3 * self.INTERVAL
        ):
            return counts
        return None

    def _run(self, stop):
        self._refresh()
        while not stop.wait(self.INTERVAL):
            self._refresh()
        self._refresh()

    @contextmanager
    def observe(self, dispatcher):
        # Repeater owns this Dispatcher. Never displace another consumer of
        # Core's single TX callback, or mistake an unavailable source for zero.
        if self._db is None or dispatcher.packet_sent_callback is not None:
            yield
            return
        sent = self._sent
        stop = threading.Event()
        worker = threading.Thread(target=self._run, args=(stop,), name="radio-traffic", daemon=True)
        dispatcher.add_raw_packet_subscriber(self._received)
        dispatcher.set_packet_sent_callback(sent)
        self._source = (dispatcher, sent)
        try:
            worker.start()
            yield
        finally:
            dispatcher.remove_raw_packet_subscriber(self._received)
            stop.set()
            if worker.ident is not None:
                worker.join()
            if dispatcher.packet_sent_callback is sent:
                dispatcher.set_packet_sent_callback(None)
            self._source = None
            self._cached = None
