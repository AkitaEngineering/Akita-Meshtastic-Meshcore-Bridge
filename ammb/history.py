"""Bounded bridge telemetry with optional SQLite retention."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import time
from collections import deque
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from threading import Lock
from uuid import uuid4

LIVE_MINUTES = 60
MINUTE = 60
MAX_EVENTS = 720
LOGGER = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS history_samples (
    minute INTEGER, runtime TEXT, to_external INTEGER, to_meshtastic INTEGER, counts TEXT,
    PRIMARY KEY (minute, runtime)
);
CREATE TABLE IF NOT EXISTS history_events (
    timestamp REAL, runtime TEXT, sequence INTEGER, kind TEXT, detail TEXT,
    PRIMARY KEY (timestamp, runtime, sequence)
);
"""


def history_minute(timestamp: float) -> int:
    return int(timestamp) // MINUTE * MINUTE


@dataclass
class HistorySample:
    minute: int
    peak_to_external: int = 0
    peak_to_meshtastic: int = 0
    counts: dict[str, int] = field(default_factory=dict)

    def increment(self, counter: str, amount: int = 1) -> None:
        self.counts[counter] = self.counts.get(counter, 0) + amount

    def merge(self, sample: HistorySample) -> None:
        self.peak_to_external = max(self.peak_to_external, sample.peak_to_external)
        self.peak_to_meshtastic = max(self.peak_to_meshtastic, sample.peak_to_meshtastic)
        for counter, amount in sample.counts.items():
            self.increment(counter, amount)


@dataclass(frozen=True)
class HistoryEvent:
    timestamp: float
    kind: str
    detail: str


@dataclass(frozen=True)
class HistorySnapshot:
    samples: tuple[HistorySample, ...] = ()
    events: tuple[HistoryEvent, ...] = ()


def read_history(path: Path, minutes: int, *, now: float | None = None) -> HistorySnapshot:
    """Read retained data without creating a file or opening the radio interfaces."""
    if not path.is_file():
        raise FileNotFoundError(f"No history database file at {path}")
    now = time.time() if now is None else now
    start = history_minute(now) - (minutes - 1) * MINUTE
    uri = path.resolve().as_uri() + "?mode=ro"
    buckets: dict[int, HistorySample] = {}
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        for minute, tx, rx, counts in db.execute(
            "SELECT minute, to_external, to_meshtastic, counts FROM history_samples "
            "WHERE minute BETWEEN ? AND ? ORDER BY minute", (start, history_minute(now)),
        ):
            counters = json.loads(counts)
            if not isinstance(counters, dict):
                raise ValueError("Invalid counters in bridge history database")
            bucket = buckets.setdefault(minute, HistorySample(minute))
            bucket.merge(HistorySample(minute, tx, rx, counters))
        events = tuple(HistoryEvent(*row) for row in db.execute(
            "SELECT timestamp, kind, detail FROM history_events "
            "WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp", (start, now),
        ))
    return HistorySnapshot(tuple(buckets.values()), events)


class BridgeHistory:
    """Collect one-minute counters and queue peaks without writing on radio threads."""

    def __init__(self, path: str | None = None, retention_hours: int = 168):
        self.path = Path(path) if path else None
        self.retention_hours = retention_hours
        self._runtime = uuid4().hex
        self._lock = Lock()
        self._samples: dict[int, HistorySample] = {}
        self._dirty: set[int] = set()
        self._events: deque[tuple[int, HistoryEvent]] = deque(maxlen=MAX_EVENTS)
        self._pending_events: deque[tuple[int, HistoryEvent]] = deque(maxlen=MAX_EVENTS)
        self._event_sequence = 0
        self._links: dict[str, bool] = {}
        self._issue_minute = -1
        self._issues: set[str] = set()
        self._restored = HistorySnapshot()
        self._last_flush_minute: int | None = None

    def _open(self) -> sqlite3.Connection:
        assert self.path is not None
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if not self.path.is_file():
                raise OSError(f"History path is not a regular file: {self.path}")
        else:
            os.close(fd)
        return sqlite3.connect(self.path, timeout=1)

    def start(self) -> None:
        if self.path is not None:
            try:
                with closing(self._open()) as db:
                    db.executescript(_SCHEMA)
                restored = read_history(self.path, LIVE_MINUTES)
                with self._lock:
                    self._restored = HistorySnapshot(restored.samples, restored.events[-MAX_EVENTS:])
            except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
                LOGGER.warning("Unable to load retained bridge history: %s", exc)
        self.record_event("bridge", "Bridge started")

    def _bucket(self, minute: int) -> HistorySample:
        """Return the writable sample while holding the history lock."""
        sample = self._samples.get(minute)
        if sample is None:
            cutoff = minute - (LIVE_MINUTES - 1) * MINUTE
            for expired in tuple(self._samples):
                if expired < cutoff or expired > minute:
                    del self._samples[expired]
                    self._dirty.discard(expired)
            sample = self._samples[minute] = HistorySample(minute)
        if self.path is not None:
            self._dirty.add(minute)
        return sample

    def count(self, counter: str) -> None:
        with self._lock:
            self._bucket(history_minute(time.time())).increment(counter)

    def _add_event(self, event: HistoryEvent) -> None:
        """Append an event while holding the history lock."""
        self._event_sequence += 1
        entry = (self._event_sequence, event)
        self._events.append(entry)
        if self.path is not None:
            self._pending_events.append(entry)

    def record_event(self, kind: str, detail: str) -> None:
        with self._lock:
            self._add_event(HistoryEvent(time.time(), kind, detail))

    def record_link(self, link: str, connected: bool) -> None:
        with self._lock:
            previous = self._links.get(link)
            if previous == connected:
                return
            self._links[link] = connected
            if connected:
                label = "reconnected" if previous is False else "connected"
            else:
                label = "disconnected" if previous is True else "unavailable"
            self._add_event(HistoryEvent(time.time(), "link", f"{link} {label}"))

    def record_issue(self, category: str, detail: str) -> None:
        with self._lock:
            now = time.time()
            minute = history_minute(now)
            self._bucket(minute).increment(category)
            if self._issue_minute != minute:
                self._issue_minute = minute
                self._issues.clear()
            if detail not in self._issues:
                self._issues.add(detail)
                self._add_event(HistoryEvent(now, "routing", detail))

    def sample_queues(self, to_external: int, to_meshtastic: int) -> None:
        with self._lock:
            minute = history_minute(time.time())
            sample = self._bucket(minute)
            sample.peak_to_external = max(sample.peak_to_external, to_external)
            sample.peak_to_meshtastic = max(sample.peak_to_meshtastic, to_meshtastic)
        if self.path is not None and self._last_flush_minute != minute:
            self._last_flush_minute = minute
            self._flush(before=minute)

    def stop(self, to_external: int, to_meshtastic: int) -> None:
        self.sample_queues(to_external, to_meshtastic)
        self.record_event("bridge", "Bridge stopped")
        if self.path is not None:
            self._flush()

    def _flush(self, *, before: int | None = None) -> None:
        with self._lock:
            minutes = {minute for minute in self._dirty if before is None or minute < before}
            rows = []
            for minute in minutes:
                sample = self._samples[minute]
                rows.append((minute, self._runtime, sample.peak_to_external,
                             sample.peak_to_meshtastic, json.dumps(sample.counts)))
            events = [(event.timestamp, self._runtime, seq, event.kind, event.detail)
                      for seq, event in self._pending_events]
            self._dirty.difference_update(minutes)
        try:
            with closing(self._open()) as db:
                db.executescript(_SCHEMA)
                cutoff = time.time() - self.retention_hours * 3600
                with db:
                    db.executemany("INSERT OR REPLACE INTO history_samples VALUES (?, ?, ?, ?, ?)", rows)
                    db.executemany("INSERT OR IGNORE INTO history_events VALUES (?, ?, ?, ?, ?)", events)
                    db.execute("DELETE FROM history_samples WHERE minute < ?", (history_minute(cutoff),))
                    db.execute("DELETE FROM history_events WHERE timestamp < ?", (cutoff,))
        except (OSError, sqlite3.Error) as exc:
            LOGGER.warning("Unable to save bridge history: %s", exc)
            with self._lock:
                self._dirty.update(minutes.intersection(self._samples))
            return
        if events:
            last_sequence = events[-1][2]
            with self._lock:
                while self._pending_events and self._pending_events[0][0] <= last_sequence:
                    self._pending_events.popleft()

    def snapshot(self) -> HistorySnapshot:
        now = time.time()
        minute = history_minute(now)
        cutoff = minute - (LIVE_MINUTES - 1) * MINUTE
        with self._lock:
            buckets: dict[int, HistorySample] = {}
            for sample in (*self._restored.samples, *self._samples.values()):
                if cutoff <= sample.minute <= minute:
                    buckets.setdefault(sample.minute, HistorySample(sample.minute)).merge(sample)
            events = (*self._restored.events, *(event for _, event in self._events))
            recent = sorted((event for event in events if cutoff <= event.timestamp <= now),
                            key=lambda event: event.timestamp)
            return HistorySnapshot(tuple(buckets[key] for key in sorted(buckets)), tuple(recent[-MAX_EVENTS:]))
