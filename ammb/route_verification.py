"""Correlate operator-sent route test messages with bridge and receiver observations."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from math import ceil
from secrets import token_hex
from threading import Lock
from time import monotonic
from typing import Callable, Literal

RouteDirection = Literal["to_external", "to_meshtastic"]
TO_EXTERNAL: RouteDirection = "to_external"
TO_MESHTASTIC: RouteDirection = "to_meshtastic"


@dataclass(frozen=True)
class VerificationLeg:
    direction: RouteDirection
    code: str
    source_channel: int | None
    handoff_channel: int | None
    arrived_at: datetime | None = None
    arrived_channel: int | None = None
    handed_off_at: datetime | None = None
    confirmed_at: datetime | None = None
    issue: str | None = None


@dataclass(frozen=True)
class VerificationSnapshot:
    legs: tuple[VerificationLeg, ...] = ()
    seconds_remaining: int = 0


class RouteVerification:
    """One bounded test session per bridge, with a distinct code per direction."""

    def __init__(
        self, duration_seconds: int = 300, *, on_confirmation: Callable[[RouteDirection], None] | None = None,
    ) -> None:
        self._lock = Lock()
        self._duration_seconds = duration_seconds
        self._on_confirmation = on_confirmation
        self._deadline = 0.0
        self._legs: dict[RouteDirection, VerificationLeg] = {}

    def start(self, meshtastic_channel: int, meshcore_channel: int | None) -> None:
        if not 0 <= meshtastic_channel <= 7 or (meshcore_channel is not None and not 0 <= meshcore_channel <= 7):
            raise ValueError("Choose a channel index from 0 to 7.")
        suffix = token_hex(5).upper()
        # An observer publish reports the original Meshtastic channel. The
        # observer input does not carry a numeric MeshCore channel index.
        external_handoff = meshtastic_channel if meshcore_channel is None else meshcore_channel
        with self._lock:
            self._legs = {
                TO_EXTERNAL: VerificationLeg(
                    TO_EXTERNAL, f"AMMB-MT-{suffix}", meshtastic_channel, external_handoff,
                ),
                TO_MESHTASTIC: VerificationLeg(
                    TO_MESHTASTIC, f"AMMB-MC-{suffix}", meshcore_channel, meshtastic_channel,
                ),
            }
            self._deadline = monotonic() + self._duration_seconds

    def snapshot(self) -> VerificationSnapshot:
        with self._lock:
            return VerificationSnapshot(tuple(self._legs.values()), max(0, ceil(self._deadline - monotonic())))

    def _pending_leg(self, direction: RouteDirection, text: object) -> VerificationLeg | None:
        """Find a pending probe while holding the lock."""
        leg = self._legs.get(direction)
        if leg is None or leg.handed_off_at is not None or monotonic() >= self._deadline:
            return None
        # MeshCore group text may carry a sender prefix.
        if isinstance(text, str) and text.strip().rsplit(": ", 1)[-1].upper() == leg.code:
            return leg
        return None

    def receive(self, direction: RouteDirection, text: object, channel: int | None) -> None:
        with self._lock:
            leg = self._pending_leg(direction, text)
            if leg is None:
                return
            if leg.source_channel is not None and channel != leg.source_channel:
                if leg.arrived_channel == leg.source_channel:
                    return
                issue = f"Received on channel {channel}. Test expects channel {leg.source_channel}."
            else:
                issue = None
            self._legs[direction] = replace(
                leg, arrived_at=datetime.now(), arrived_channel=channel, issue=issue,
            )

    def handoff(self, direction: RouteDirection, text: object, channel: int | None) -> None:
        with self._lock:
            leg = self._pending_leg(direction, text)
            if leg is None or leg.arrived_at is None or channel != leg.handoff_channel:
                return
            if leg.source_channel is not None and leg.arrived_channel != leg.source_channel:
                return
            self._legs[direction] = replace(leg, handed_off_at=datetime.now(), issue=None)

    def record_issue(self, direction: RouteDirection, text: object, reason: str) -> None:
        with self._lock:
            leg = self._pending_leg(direction, text)
            if leg is not None and leg.arrived_at is not None:
                self._legs[direction] = replace(leg, issue=reason)

    def confirm(self, code: str) -> str:
        """Accept the exact code an operator read on a separate receiving radio."""
        code = code.strip().upper()
        with self._lock:
            if self._legs and monotonic() >= self._deadline:
                return "This test expired. Start a new test to record reception."
            for leg in self._legs.values():
                if leg.code != code:
                    continue
                if leg.handed_off_at is None:
                    return "The bridge has yet to hand off this code. Check the trace and try again."
                if leg.confirmed_at is None:
                    self._legs[leg.direction] = replace(leg, confirmed_at=datetime.now())
                    if self._on_confirmation is not None:
                        self._on_confirmation(leg.direction)
                return "Reception recorded for this direction."
        return "Enter the exact test code displayed on the destination radio."
