from google.protobuf.json_format import MessageToJson
# ammb/meshtastic_handler.py
"""
Handles all interactions with the Meshtastic device and network.
"""

import logging
import threading
import time
from queue import Empty, Full, Queue
from typing import Any, Dict, Optional

import meshtastic  # type: ignore[import]
import meshtastic.serial_interface  # type: ignore[import]
from pubsub import pub

from .config_handler import BridgeConfig
from .health import HealthStatus, get_health_monitor
from .metrics import get_metrics
from .message_logger import get_message_logger
from .rate_limiter import limiter_from_config
from .route_verification import TO_EXTERNAL, TO_MESHTASTIC
from .routing import RoutingActivity
from .validator import MessageValidator


def _format_node_id(node_num: int) -> str:
    """Format a Meshtastic node number as ``!`` plus eight hex digits.

    Packet ``from`` values are fixed32. Some protobuf decoders surface the
    high bit as a negative Python int. Masking keeps loopback detection and
    forwarded IDs stable for those nodes.
    """
    return f"!{node_num & 0xFFFFFFFF:08x}"


class MeshtasticHandler:
    """Manages connection and communication with the Meshtastic network."""

    RECONNECT_DELAY_S = 10

    def __init__(
        self,
        config: BridgeConfig,
        to_external_queue: Queue,
        from_external_queue: Queue,
        shutdown_event: threading.Event,
        *,
        routing_activity: Optional[RoutingActivity] = None,
    ):
        self.logger = logging.getLogger(__name__)
        self.config = config
        self.to_external_queue = to_external_queue
        self.to_meshtastic_queue = from_external_queue
        self.shutdown_event = shutdown_event
        self.routing_activity = routing_activity or RoutingActivity()

        self.interface: Optional[
            meshtastic.serial_interface.SerialInterface
        ] = None
        self.my_node_id: Optional[str] = None
        self.sender_thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._is_connected = threading.Event()

        # Initialize metrics, health, validator, and rate limiter
        self.metrics = get_metrics()
        self.health_monitor = get_health_monitor()
        self.validator = MessageValidator()
        self.rate_limiter = limiter_from_config(config)
        self._receive_subscribed = False
        self._disconnect_subscribed = False

    def connect(self) -> bool:
        with self._lock:
            if self.interface and self._is_connected.is_set():
                return True

            try:
                self.logger.info(
                    "Attempting connection to Meshtastic on %s...",
                    self.config.meshtastic_port,
                )
                self._is_connected.clear()
                self.my_node_id = None
                if self.interface:
                    try:
                        self.interface.close()
                    except Exception:
                        pass

                self.interface = meshtastic.serial_interface.SerialInterface(
                    self.config.meshtastic_port
                )

                self._remember_channel_names(self.interface)
                my_info = self.interface.getMyNodeInfo()
                retry_count = 0
                while (
                    not my_info or "num" not in my_info
                ) and retry_count < 3:
                    time.sleep(2)
                    my_info = self.interface.getMyNodeInfo()
                    retry_count += 1

                if my_info and "num" in my_info:
                    self.my_node_id = _format_node_id(my_info["num"])
                    user_id = my_info.get("user", {}).get("id", "N/A")
                    self.logger.info(
                        "Connected to Meshtastic device. Node ID: %s (%s)",
                        self.my_node_id,
                        user_id,
                    )
                    self._is_connected.set()
                    self.metrics.record_meshtastic_connection()
                    self.routing_activity.record_link("Meshtastic", True)
                    self.health_monitor.update_component(
                        "meshtastic", HealthStatus.HEALTHY, "Connected"
                    )
                else:
                    self.logger.warning(
                        "Connected to Meshtastic but failed to retrieve "
                        "node info."
                    )
                    self._is_connected.set()
                    self.metrics.record_meshtastic_connection()
                    self.routing_activity.record_link("Meshtastic", True)
                    self.health_monitor.update_component(
                        "meshtastic",
                        HealthStatus.DEGRADED,
                        "Connected but node info "
                        "unavailable",
                    )

                if not self._receive_subscribed:
                    pub.subscribe(
                        self._on_meshtastic_receive,
                        "meshtastic.receive",
                        weak=False,
                    )
                    self._receive_subscribed = True
                    self.logger.info(
                        "Meshtastic receive callback registered."
                    )
                if not self._disconnect_subscribed:
                    pub.subscribe(
                        self._on_meshtastic_disconnect,
                        "meshtastic.connection.lost",
                    )
                    self._disconnect_subscribed = True
                return True

            except Exception as e:
                self.logger.error(
                    "Error connecting to Meshtastic device %s: %s",
                    self.config.meshtastic_port,
                    e,
                    exc_info=False,
                )
                if self.interface:
                    try:
                        self.interface.close()
                    except Exception:
                        pass
                self.interface = None
                self.my_node_id = None
                self._is_connected.clear()
                self.metrics.record_meshtastic_disconnection()
                self.routing_activity.record_link("Meshtastic", False)
                self.health_monitor.update_component(
                    "meshtastic",
                    HealthStatus.UNHEALTHY,
                    f"Connection failed: {e}",
                )
                return False

    def start_sender(self):
        if self.sender_thread and self.sender_thread.is_alive():
            return
        self.logger.info("Starting Meshtastic sender thread...")
        self.sender_thread = threading.Thread(
            target=self._meshtastic_sender_loop,
            daemon=True,
            name="MeshtasticSender",
        )
        self.sender_thread.start()

    def stop(self):
        self.logger.info("Stopping Meshtastic handler...")
        try:
            pub.unsubscribe(self._on_meshtastic_receive, "meshtastic.receive")
        except Exception:
            pass

        self._receive_subscribed = False
        try:
            pub.unsubscribe(
                self._on_meshtastic_disconnect, "meshtastic.connection.lost"
            )
        except Exception:
            pass
        self._disconnect_subscribed = False

        with self._lock:
            if self.interface:
                try:
                    self.interface.close()
                except Exception as e:
                    self.logger.error(
                        "Error closing Meshtastic interface: %s",
                        e,
                    )
                finally:
                    self.interface = None
                    self.my_node_id = None
                    self._is_connected.clear()
                    self.metrics.record_meshtastic_disconnection()
                    self.health_monitor.update_component(
                        "meshtastic", HealthStatus.UNHEALTHY, "Disconnected"
                    )

        if self.sender_thread and self.sender_thread.is_alive():
            self.sender_thread.join(timeout=5)

        self.logger.info("Meshtastic handler stopped.")

    def _on_meshtastic_disconnect(self, interface: Any):
        if interface is not self.interface or self.shutdown_event.is_set():
            return
        self._is_connected.clear()
        self.metrics.record_meshtastic_disconnection()
        self.routing_activity.record_link("Meshtastic", False)
        self.health_monitor.update_component(
            "meshtastic", HealthStatus.UNHEALTHY, "Connection lost; reconnecting"
        )

    def _reconnect_delay(self) -> float:
        delay = getattr(self.config, "meshtastic_retry_delay_s", None)
        if delay:
            return float(delay)
        return float(self.RECONNECT_DELAY_S)

    def _remember_channel_names(self, interface: Any) -> None:
        local_node = getattr(interface, "localNode", None)
        channels = getattr(local_node, "channels", None)
        names: dict[int, str] = {}
        for channel in channels or ():
            index = getattr(channel, "index", None)
            name = getattr(getattr(channel, "settings", None), "name", None)
            if isinstance(index, int) and isinstance(name, str) and name.strip():
                names[index] = " ".join(name.split())
        self.routing_activity.set_meshtastic_channels(names)

    def _resolve_sender_display_name(
        self,
        interface: Any,
        sender_id_num: Any,
    ) -> Optional[str]:
        source_interface = interface or self.interface
        nodes_by_num = getattr(source_interface, "nodesByNum", None)
        if not isinstance(sender_id_num, int) or not isinstance(nodes_by_num, dict):
            return None

        node_info = nodes_by_num.get(sender_id_num)
        if not isinstance(node_info, dict):
            return None

        user_info = node_info.get("user")
        if not isinstance(user_info, dict):
            return None

        for field in ("longName", "shortName"):
            value = user_info.get(field)
            if isinstance(value, str) and value.strip():
                return value.strip()

        return None

    def _on_meshtastic_receive(self, packet: Dict[str, Any], interface: Any, weak=None):
        if self.shutdown_event.is_set():
            return
        if self.interface is not None and interface is not self.interface:
            return
        try:
            # Log raw protobuf as JSON if available
            try:
                if hasattr(interface, 'lastPacket') and interface.lastPacket:
                    # lastPacket is a protobuf object
                    json_str = MessageToJson(interface.lastPacket)
                    self.logger.debug("Raw protobuf (incoming) as JSON: %s", json_str)
            except Exception as e:
                self.logger.debug("Could not convert incoming protobuf to JSON: %s", e)
            if not packet or "from" not in packet:
                return

            sender_id_num = packet.get("from")
            sender_id_hex = (
                _format_node_id(sender_id_num)
                if isinstance(sender_id_num, int)
                else "UNKNOWN"
            )
            sender_display_name = self._resolve_sender_display_name(
                interface,
                sender_id_num,
            )
            portnum = packet.get("decoded", {}).get("portnum", "UNKNOWN")
            payload_bytes = packet.get("decoded", {}).get("payload")

            # Loopback Prevention
            bridge_id_lower = (
                self.config.bridge_node_id.lower()
                if self.config.bridge_node_id
                else None
            )
            my_node_id_lower = (
                self.my_node_id.lower() if self.my_node_id else None
            )
            sender_id_lower = sender_id_hex.lower()

            if (bridge_id_lower and sender_id_lower == bridge_id_lower) or (
                my_node_id_lower and sender_id_lower == my_node_id_lower
            ):
                return

            portnum_str = str(portnum) if portnum else "UNKNOWN"
            if isinstance(sender_id_num, int):
                if portnum_str == "NODEINFO_APP":
                    self.routing_activity.observe_node(
                        "Meshtastic", sender_id_hex,
                        name=sender_display_name, advert_at=time.time(),
                    )
                elif portnum_str == "TEXT_MESSAGE_APP" and payload_bytes:
                    self.routing_activity.observe_node(
                        "Meshtastic", sender_id_hex,
                        name=sender_display_name, message=True,
                    )

            translated_payload = None
            message_type = "meshtastic_message"

            if portnum_str == "TEXT_MESSAGE_APP" and payload_bytes:
                try:
                    text_payload = payload_bytes.decode(
                        "utf-8", errors="replace"
                    )
                    self.logger.info(
                        "Meshtastic RX <%s> From %s: %r",
                        portnum_str,
                        sender_id_hex,
                        text_payload,
                    )
                    translated_payload = text_payload
                except UnicodeDecodeError:
                    translated_payload = repr(payload_bytes)

            elif portnum_str == "POSITION_APP":
                pos_data = packet.get("decoded", {}).get("position", {})
                translated_payload = {
                    "latitude": pos_data.get("latitude"),
                    "longitude": pos_data.get("longitude"),
                    "altitude": pos_data.get("altitude"),
                    "timestamp_gps": pos_data.get("time"),
                }
                message_type = "meshtastic_position"

            else:
                return

            if translated_payload is not None:
                self.routing_activity.record_received(TO_EXTERNAL)
                channel = packet.get("channel", 0) or 0
                self.routing_activity.verification.receive(TO_EXTERNAL, translated_payload, channel)
                external_message = {
                    "type": message_type,
                    "sender_meshtastic_id": sender_id_hex,
                    "portnum": portnum_str,
                    "payload": translated_payload,
                    "timestamp_rx": time.time(),
                    "rx_rssi": packet.get("rxRssi"),
                    "rx_snr": packet.get("rxSnr"),
                    "channel_index": channel,
                }
                if sender_display_name is not None:
                    external_message["sender_display_name"] = sender_display_name

                try:
                    self.to_external_queue.put_nowait(external_message)
                    get_message_logger().log_message(
                        external_message, "meshtastic_to_external"
                    )
                    payload_size = (
                        len(str(translated_payload).encode("utf-8"))
                        if translated_payload
                        else 0
                    )
                    self.metrics.record_meshtastic_received(payload_size)
                    self.health_monitor.update_component(
                        "meshtastic",
                        HealthStatus.HEALTHY,
                        "Meshtastic RX received",
                    )
                    self.logger.debug(
                        "Queued message from %s for external handler.",
                        sender_id_hex,
                    )
                except Full:
                    self.logger.warning("External handler send queue is full.")
                    self.metrics.record_dropped("meshtastic")
                    self.routing_activity.record_issue(
                        TO_EXTERNAL, "Dropped", "External send queue full", text=translated_payload,
                    )
                except Exception as e:
                    self.logger.error(
                        "Error processing incoming Meshtastic packet: %s",
                        e,
                        exc_info=True,
                    )
        except Exception as e:
            self.logger.error(
                "Unhandled error processing Meshtastic packet: %s",
                e,
                exc_info=True,
            )

    def _defer_meshtastic_send(self, item: Dict[str, Any]) -> None:
        """Put a message back after the radio drops it mid-send."""
        self._is_connected.clear()
        try:
            self.to_meshtastic_queue.put_nowait(item)
            self.logger.warning(
                "Meshtastic link dropped; message queued for retry."
            )
            self.routing_activity.record_issue(
                TO_MESHTASTIC, "Retrying", "Meshtastic link dropped", text=item.get("text"),
            )
        except Full:
            self.logger.warning(
                "Meshtastic queue full; dropping deferred message."
            )
            self.metrics.record_dropped("meshtastic")
            self.routing_activity.record_issue(
                TO_MESHTASTIC, "Dropped", "Meshtastic retry queue full", text=item.get("text"),
            )
        self.shutdown_event.wait(self._reconnect_delay())

    def _meshtastic_sender_loop(self):
        self.logger.info("Meshtastic sender loop started.")
        while not self.shutdown_event.is_set():
            if not self._is_connected.is_set():
                if not self.to_meshtastic_queue.empty():
                    self.routing_activity.record_issue(TO_MESHTASTIC, "Waiting", "Meshtastic disconnected")
                self.logger.warning(
                    "Meshtastic disconnected. Attempting reconnect..."
                )
                if not self.connect():
                    self.shutdown_event.wait(self._reconnect_delay())
                    continue

            self.health_monitor.note_alive("meshtastic")
            try:
                item: Optional[Dict[str, Any]] = self.to_meshtastic_queue.get(
                    timeout=1
                )
            except Empty:
                continue
            except Exception as e:
                self.logger.error(
                    "Critical error in meshtastic_sender_loop: %s",
                    e,
                    exc_info=True,
                )
                self._is_connected.clear()
                self.shutdown_event.wait(self._reconnect_delay())
                continue

            defer = False
            try:
                if not item:
                    continue

                # Validate and sanitize message
                is_valid, error_msg = (
                    self.validator.validate_meshtastic_message(item)
                )
                if not is_valid:
                    self.logger.warning(
                        "Invalid message rejected: %s",
                        error_msg,
                    )
                    self.metrics.record_error("meshtastic")
                    self.routing_activity.record_issue(
                        TO_MESHTASTIC, "Skipped", "Invalid Meshtastic message", text=item.get("text"),
                    )
                    continue

                # Check rate limit
                if not self.rate_limiter.check_rate_limit("meshtastic_sender"):
                    self.logger.warning(
                        "Rate limit exceeded for Meshtastic sender"
                    )
                    self.metrics.record_rate_limit_violation(
                        "meshtastic_sender"
                    )
                    self.routing_activity.record_issue(
                        TO_MESHTASTIC, "Skipped", "Meshtastic send rate limit",
                        text=item.get("text"), category="rate_limited",
                    )
                    continue

                # Sanitize message
                item = self.validator.sanitize_meshtastic_message(item)

                destination = item.get("destination")
                text_to_send = item.get("text")
                channel_index = item.get("channel_index", 0)
                want_ack = item.get("want_ack", False)

                if not (destination and isinstance(text_to_send, str)):
                    continue

                log_payload = (
                    (text_to_send[:100] + "...")
                    if len(text_to_send) > 100
                    else text_to_send
                )
                self.logger.info(
                    "Meshtastic TX -> Dest: %s, Payload: '%s'",
                    destination,
                    log_payload,
                )

                # Log outgoing protobuf as JSON if possible
                try:
                    if (
                        self.interface
                        and hasattr(self.interface, "myInfo")
                        and self.interface.myInfo
                    ):
                        json_str = MessageToJson(self.interface.myInfo)
                        self.logger.debug(
                            "Raw protobuf (outgoing) as JSON: %s", json_str
                        )
                except Exception as e:
                    self.logger.debug(
                        "Could not convert outgoing protobuf to JSON: %s", e
                    )

                with self._lock:
                    if self.interface and self._is_connected.is_set():
                        try:
                            self.interface.sendText(
                                text=text_to_send,
                                destinationId=destination,
                                channelIndex=channel_index,
                                wantAck=want_ack,
                            )
                            self.routing_activity.record_forward(
                                TO_MESHTASTIC, text=text_to_send, channel=channel_index,
                            )
                            payload_size = len(text_to_send.encode("utf-8"))
                            self.metrics.record_meshtastic_sent(payload_size)
                            get_message_logger().log_message(
                                item, "external_to_meshtastic"
                            )
                            self.health_monitor.update_component(
                                "meshtastic",
                                HealthStatus.HEALTHY,
                                "Meshtastic TX sent",
                            )
                        except Exception as e:
                            self.logger.error(
                                "Error sending Meshtastic message: %s",
                                e,
                            )
                            if "Not connected" in str(e):
                                defer = True
                            else:
                                self.routing_activity.record_issue(
                                    TO_MESHTASTIC, "Dropped", "Meshtastic send failed", text=text_to_send,
                                )
                    else:
                        defer = True
            except Exception as e:
                self.logger.error(
                    "Critical error in meshtastic_sender_loop: %s",
                    e,
                    exc_info=True,
                )
                self._is_connected.clear()
                self.shutdown_event.wait(self._reconnect_delay())
            finally:
                if defer and item:
                    self._defer_meshtastic_send(item)
                self.to_meshtastic_queue.task_done()

        self.logger.info("Meshtastic sender loop stopped.")
