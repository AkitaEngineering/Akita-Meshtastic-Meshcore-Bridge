"""Effective bridge routes and recent activity for the operator."""

from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from datetime import datetime
from threading import Lock

from .config_handler import BridgeConfig
from .history import BridgeHistory
from .route_verification import TO_EXTERNAL, RouteDirection, RouteVerification


def serial_channel_pair(config: BridgeConfig) -> tuple[int, int] | None:
    """Return the channel pair when serial filtering is enabled."""
    meshtastic = config.meshtastic_channel_index
    meshcore = config.meshcore_channel_index
    if meshtastic is None or meshcore is None:
        return None
    return meshtastic, meshcore


def describe_route(
    config: BridgeConfig,
    meshtastic_channels: dict[int, str] | None = None,
    serial_protocol: str | None = None,
) -> str:
    """Describe forwarding using the same channel settings as the handlers."""
    if not (config.meshtastic_port or "").strip():
        return "Meshtastic disabled (no serial port)"

    def meshtastic_channel(index: int) -> str:
        name = (meshtastic_channels or {}).get(index)
        label = f"Meshtastic ch {index}"
        return f"{label} ({name})" if name else label

    if config.external_transport == "mqtt":
        observer_channel = config.meshtastic_channel_index or 0
        outgoing = config.mqtt_payload_format or "json"
        return (
            f"Meshtastic → MQTT publish ({outgoing}) · MQTT input → channel in message "
            f"(observer packets → {meshtastic_channel(observer_channel)})"
        )

    protocol = (serial_protocol or config.serial_protocol or "").lower()
    pair = serial_channel_pair(config)
    if protocol == "companion_radio":
        if pair is None:
            return "Meshtastic ↔ MeshCore (keep channel indexes)"
        meshtastic, meshcore = pair
        return f"{meshtastic_channel(meshtastic)} ↔ MeshCore ch {meshcore}"

    if protocol == "raw_serial":
        if pair is None:
            return f"Meshtastic → raw serial · raw serial → {meshtastic_channel(0)}"
        meshtastic, meshcore = pair
        incoming = (
            meshtastic_channel(meshtastic) if meshcore == 0 else "filtered (raw input uses ch 0)"
        )
        return f"Meshtastic → raw serial · raw serial → {incoming}"

    if pair is None:
        return "Meshtastic ↔ serial JSON (keep channel indexes)"
    meshtastic, meshcore = pair
    return (
        f"Meshtastic → serial JSON (keep channel indexes) · "
        f"serial JSON ch {meshcore} → {meshtastic_channel(meshtastic)}"
    )


@dataclass(frozen=True)
class RouteIssue:
    timestamp: datetime
    status: str
    reason: str


@dataclass(frozen=True)
class NodeActivity:
    network: str
    node_id: str
    name: str | None = None
    last_advert: float = 0
    last_message: float = 0

    @property
    def last_heard(self) -> float:
        return max(self.last_advert, self.last_message)


@dataclass(frozen=True)
class RoutingSnapshot:
    forwarded: dict[RouteDirection, datetime] = field(default_factory=dict)
    issues: dict[RouteDirection, RouteIssue] = field(default_factory=dict)
    nodes: tuple[NodeActivity, ...] = ()
    meshtastic_channels: dict[int, str] = field(default_factory=dict)
    serial_protocol: str | None = None


class RoutingActivity:
    """Bounded, thread-safe observations owned by one bridge runtime."""

    MAX_NODES = 256

    def __init__(self, history: BridgeHistory | None = None) -> None:
        self._lock = Lock()
        self.history = history
        self.verification = RouteVerification(on_confirmation=self._record_confirmation)
        self._forwarded: dict[RouteDirection, datetime] = {}
        self._issues: dict[RouteDirection, RouteIssue] = {}
        self._nodes: dict[tuple[str, str], NodeActivity] = {}
        self._meshtastic_channels: dict[int, str] = {}
        self._serial_protocol: str | None = None

    @staticmethod
    def _destination(direction: RouteDirection) -> str:
        return "external" if direction == TO_EXTERNAL else "Meshtastic"

    def _record_confirmation(self, direction: RouteDirection) -> None:
        if self.history is not None:
            self.history.record_event("verification", f"Reception confirmed toward {self._destination(direction)}")

    def record_link(self, link: str, connected: bool) -> None:
        if self.history is not None:
            self.history.record_link(link, connected)

    def record_received(self, direction: RouteDirection) -> None:
        if self.history is not None:
            self.history.count(f"received_{direction}")

    def record_forward(
        self, direction: RouteDirection, *, text: object = None, channel: int | None = None,
    ) -> None:
        with self._lock:
            self._forwarded[direction] = datetime.now()
        if self.history is not None:
            self.history.count(f"forwarded_{direction}")
        if text is not None:
            self.verification.handoff(direction, text, channel)

    def record_issue(
        self, direction: RouteDirection, status: str, reason: str, *, text: object = None, category: str | None = None,
    ) -> None:
        if text is not None:
            self.verification.record_issue(direction, text, reason)
        with self._lock:
            previous = self._issues.get(direction)
            if (
                status == "Waiting"
                and previous is not None
                and (previous.status, previous.reason) == (status, reason)
                and self._forwarded.get(direction, datetime.min) < previous.timestamp
            ):
                return
            self._issues[direction] = RouteIssue(datetime.now(), status, reason)
        if self.history is not None:
            self.history.record_issue(category or status.lower(), f"To {self._destination(direction)} · {reason}")

    def set_meshtastic_channels(self, channels: dict[int, str]) -> None:
        with self._lock:
            self._meshtastic_channels = channels.copy()

    def set_serial_protocol(self, protocol: str) -> None:
        with self._lock:
            self._serial_protocol = protocol

    def observe_node(
        self,
        network: str,
        node_id: str,
        *,
        name: str | None = None,
        advert_at: float = 0,
        message: bool = False,
    ) -> None:
        display_name = " ".join(name.split()) if name else ""
        with self._lock:
            key = (network, node_id)
            node = self._nodes.get(key)
            if node is None and network == "MeshCore":
                # Contact messages carry only a six-byte public-key prefix.
                prefix = node_id[:12]
                matches = [
                    stored_key for stored_key in self._nodes
                    if stored_key[0] == network and len(stored_key[1]) > 12
                    and stored_key[1].startswith(prefix)
                ]
                if len(node_id) == 12 and len(matches) == 1:
                    key = matches[0]
                    node = self._nodes[key]
                elif len(node_id) > 12 and not matches:
                    node = self._nodes.pop((network, prefix), None)

            if node is None:
                node = NodeActivity(network, node_id)
            self._nodes[key] = replace(
                node,
                node_id=key[1],
                name=display_name or node.name,
                last_advert=max(advert_at, node.last_advert),
                last_message=time.time() if message else node.last_message,
            )
            if len(self._nodes) > self.MAX_NODES:
                oldest = min(self._nodes, key=lambda item: self._nodes[item].last_heard)
                del self._nodes[oldest]

    def snapshot(self) -> RoutingSnapshot:
        with self._lock:
            return RoutingSnapshot(
                forwarded=self._forwarded.copy(),
                issues=self._issues.copy(),
                nodes=tuple(sorted(
                    self._nodes.values(), key=lambda node: node.last_heard, reverse=True,
                )),
                meshtastic_channels=self._meshtastic_channels.copy(),
                serial_protocol=self._serial_protocol,
            )
