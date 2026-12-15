# ammb/meshcore_handler.py
"""
Handles interactions with an external device via a **Serial** port.
"""

import json
import logging
import threading
import time
from queue import Empty, Full, Queue
from typing import Any, Dict, Optional

import serial

from .config_handler import BridgeConfig
from .health import HealthStatus, get_health_monitor
from .metrics import get_metrics
from .protocol import MeshcoreProtocolHandler, get_serial_protocol_handler
from .message_logger import get_message_logger
from .rate_limiter import limiter_from_config
from .route_verification import TO_EXTERNAL, TO_MESHTASTIC
from .routing import RoutingActivity, serial_channel_pair
from .validator import MessageValidator


class MeshcoreHandler:
    """Manages Serial connection and communication with an external device."""

    RECONNECT_DELAY_S = 10
    AUTO_DETECT_FAILURE_THRESHOLD = 5
    receiver_thread: Optional[threading.Thread]
    sender_thread: Optional[threading.Thread]
    _contacts_poll_thread: Optional[threading.Thread]

    def start_threads(self):
        """Start the receiver and sender threads for MeshcoreHandler."""
        if self.receiver_thread and self.receiver_thread.is_alive():
            self.logger.warning("Serial receiver thread already started.")
        else:
            self.logger.info("Starting Serial receiver thread...")
            self.receiver_thread = threading.Thread(
                target=self._serial_receiver_loop,
                daemon=True,
                name="SerialReceiver",
            )
            self.receiver_thread.start()

        if self.sender_thread and self.sender_thread.is_alive():
            self.logger.warning("Serial sender thread already started.")
        else:
            self.logger.info("Starting Serial sender thread...")
            self.sender_thread = threading.Thread(
                target=self._serial_sender_loop,
                daemon=True,
                name="SerialSender",
            )
            self.sender_thread.start()

        if (
            self._protocol_name == "companion_radio"
            and self._companion_contacts_poll_s > 0
        ):
            if self._contacts_poll_thread and self._contacts_poll_thread.is_alive():
                self.logger.warning("Companion contacts poll thread already started.")
            else:
                self.logger.info("Starting Companion contacts poll thread...")
                self._contacts_poll_thread = threading.Thread(
                    target=self._contacts_poll_loop,
                    daemon=True,
                    name="CompanionContactsPoll",
                )
                self._contacts_poll_thread.start()

    def __init__(
        self,
        config: BridgeConfig,
        to_meshtastic_queue: Queue,
        from_meshtastic_queue: Queue,
        shutdown_event: threading.Event,
        *,
        routing_activity: Optional[RoutingActivity] = None,
    ):
        self.logger = logging.getLogger(__name__)
        self.config = config
        self.to_meshtastic_queue = to_meshtastic_queue
        self.to_serial_queue = from_meshtastic_queue
        self.shutdown_event = shutdown_event
        self.routing_activity = routing_activity or RoutingActivity()

        self.serial_port: Optional[serial.Serial] = None
        self.receiver_thread = None
        self.sender_thread = None
        self._contacts_poll_thread = None
        # Startup commands use the same port lock as the worker threads.
        self._lock = threading.RLock()
        self._is_connected = threading.Event()

        # Initialize metrics, health, validator, and rate limiter
        self.metrics = get_metrics()
        self.health_monitor = get_health_monitor()
        self.validator = MessageValidator()
        self.rate_limiter = limiter_from_config(config)

        if (
            not config.serial_port
            or not config.serial_baud
            or not config.serial_protocol
        ):
            raise ValueError(
                "Serial transport selected, but required SERIAL "
                "configuration options are missing."
            )

        self._protocol_name = config.serial_protocol.lower()
        self.routing_activity.set_serial_protocol(self._protocol_name)
        self._channel_pair = serial_channel_pair(config)
        self.logger.info(f"Selected serial protocol: {self._protocol_name}")
        self._companion_handshake_enabled = getattr(
            config, "companion_handshake_enabled", True
        )
        self._companion_contacts_poll_s = int(
            getattr(config, "companion_contacts_poll_s", 0) or 0
        )
        self._companion_debug = bool(
            getattr(config, "companion_debug", False)
        )
        self._companion_msg_polling = False
        self._failure_count = 0
        self._auto_switched = False
        self._auto_switch_enabled = (
            config.serial_auto_switch is not False and self._protocol_name in {"json_newline", "raw_serial"}
        )
        self._protocols_tried = set([self._protocol_name])
        try:
            self.protocol_handler: MeshcoreProtocolHandler = (
                get_serial_protocol_handler(self._protocol_name)
            )
            self.logger.info(f"Initialized protocol handler: {type(self.protocol_handler).__name__}")
            if self._protocol_name == "companion_radio" and not self._companion_debug:
                self.protocol_handler.logger.setLevel(logging.INFO)
        except ValueError as e:
            self.logger.critical(
                "Failed to initialize serial protocol handler '%s': %s.",
                config.serial_protocol,
                e,
            )
            class DummyHandler(MeshcoreProtocolHandler):
                def read(self, port):
                    return None
                def encode(self, data):
                    return None
                def decode(self, line):
                    return None
            self.protocol_handler = DummyHandler()
            self.logger.warning("Using DummyHandler for protocol; no serial communication will occur.")
        self.logger.info("Serial Handler (MeshcoreHandler) Initialized.")

    def _switch_protocol(self):
        # Switch between json_newline and raw_serial
        if not self._auto_switch_enabled:
            self.logger.info("Protocol auto-switching is disabled by config.")
            return
        new_protocol = "raw_serial" if self._protocol_name == "json_newline" else "json_newline"
        if new_protocol in self._protocols_tried:
            self.logger.error(
                f"Both serial protocols failed to decode any valid messages. "
                f"Check your device firmware, serial settings, and protocol config. "
                f"Auto-detection is now disabled for this session."
            )
            self._auto_switch_enabled = False
            return
        self.logger.warning(
            f"Auto-switching serial protocol from {self._protocol_name} to {new_protocol} after repeated decode failures. "
            f"Check your device firmware and config."
        )
        try:
            self.protocol_handler = get_serial_protocol_handler(new_protocol)
            self._protocol_name = new_protocol
            self.routing_activity.set_serial_protocol(new_protocol)
            self._failure_count = 0
            self._auto_switched = True
            self._protocols_tried.add(new_protocol)
        except Exception as e:
            self.logger.error(f"Failed to auto-switch protocol: {e}")
            # Do not switch if handler fails
            pass

    def connect(self) -> bool:
        with self._lock:
            if self.serial_port and self.serial_port.is_open:
                self.logger.info(
                    "Serial port %s already connected.",
                    self.config.serial_port,
                )
                self._mark_serial_connected()
                return True
            self._close_serial()
            # Try to open the serial port
            try:
                self.serial_port = serial.Serial(
                    port=self.config.serial_port,
                    baudrate=self.config.serial_baud,
                    timeout=0,
                    write_timeout=1
                )
                if self.serial_port.is_open:
                    self.protocol_handler.reset_input()
                    self._failure_count = 0
                    self.logger.info(
                        "Serial port %s opened successfully.",
                        self.config.serial_port,
                    )
                    if (
                        self._protocol_name == "companion_radio"
                        and self._companion_handshake_enabled
                    ):
                        self._send_companion_handshake()
                    self._mark_serial_connected()
                    return True
                else:
                    self.logger.error(
                        "Failed to open serial port %s.",
                        self.config.serial_port,
                    )
                    self._close_serial()
                    return False
            except serial.SerialException as e:
                self.logger.error(
                    "SerialException opening port %s: %s",
                    self.config.serial_port,
                    e,
                )
                self._close_serial()
                return False
            except Exception as e:
                self.logger.error(
                    "Unexpected error opening serial port %s: %s",
                    self.config.serial_port,
                    e,
                    exc_info=True,
                )
                self._close_serial()
                return False

    def _mark_serial_connected(self) -> None:
        """Record the transition while holding the port lock."""
        if not self._is_connected.is_set():
            self.metrics.record_external_connection()
            self.routing_activity.record_link("Serial link", True)
            self.health_monitor.update_component("external", HealthStatus.HEALTHY, "Serial port open")
            self._is_connected.set()

    def _send_companion_handshake(self) -> None:
        """Send basic companion protocol handshake commands to elicit responses."""
        # CMD_DEVICE_QUERY (22) + app_target_ver (3)
        self._send_companion_command(bytes([22, 3]), "CMD_DEVICE_QUERY")
        # CMD_APP_START (1) + app_ver (3) + reserved(6) + app_name
        payload = bytes([1, 3]) + (b"\x00" * 6) + b"AMMB"
        self._send_companion_command(payload, "CMD_APP_START")
        self._companion_msg_polling = self._send_sync_next_message()

    def _send_companion_command(self, payload: bytes, label: str, level: int = logging.INFO) -> bool:
        try:
            with self._lock:
                if not self.serial_port or not self.serial_port.is_open:
                    return False
                encoded_message = self.protocol_handler.encode({"payload": payload})
                if not encoded_message:
                    self.logger.warning("Failed to encode companion command: %s", label)
                    return False
                self.serial_port.write(encoded_message)
                self.serial_port.flush()
            self.logger.log(level, "Sent companion command: %s", label)
            return True
        except Exception as e:
            self.logger.warning("Error sending companion command %s: %s", label, e)
            return False

    def _send_sync_next_message(self) -> bool:
        """Send CMD_SYNC_NEXT_MESSAGE to poll queued messages from MeshCore."""
        return self._send_companion_command(bytes([10]), "CMD_SYNC_NEXT_MESSAGE", logging.DEBUG)

    @staticmethod
    def _short_companion_id(identifier: Optional[str]) -> str:
        if not identifier:
            return "unknown"
        return identifier[:8]

    def _format_companion_event(self, decoded_msg: Dict[str, Any]) -> str:
        kind = decoded_msg.get("companion_kind") or "unknown"

        if kind == "ok":
            return "Companion command acknowledged."
        if kind == "err":
            return (
                "Companion error response received"
                f" (code={decoded_msg.get('error_code')})."
            )
        if kind == "sent":
            return (
                "Companion queued outbound message"
                f" (ack={decoded_msg.get('ack_tag')}, timeout={decoded_msg.get('timeout_ms')}ms)."
            )
        if kind == "msg_waiting":
            return "Companion reports queued messages waiting."
        if kind == "no_more_messages":
            return "Companion message queue drained."
        if kind == "contact_start":
            return (
                "Companion contact sync started"
                f" ({decoded_msg.get('contact_count', 'unknown')} contacts)."
            )
        if kind == "contact_info":
            contact = decoded_msg.get("contact") or {}
            label = contact.get("adv_name") or self._short_companion_id(
                contact.get("public_key")
            )
            return (
                "Companion contact discovered: "
                f"{label} [{self._short_companion_id(contact.get('public_key'))}]."
            )
        if kind == "contact_end":
            return (
                "Companion contact sync finished"
                f" (lastmod={decoded_msg.get('lastmod')})."
            )
        if kind == "self_info":
            info = decoded_msg.get("self_info") or {}
            label = info.get("name") or self._short_companion_id(
                info.get("public_key")
            )
            radio_freq = info.get("radio_freq")
            if isinstance(radio_freq, (int, float)):
                return f"Companion self info: {label} @ {radio_freq:.3f} MHz."
            return f"Companion self info: {label}."
        if kind == "device_info":
            info = decoded_msg.get("device_info") or {}
            model = info.get("model") or "MeshCore device"
            version = info.get("ver")
            if version:
                version_label = version
            else:
                fw_ver = info.get("fw_ver")
                version_label = f"fw {fw_ver}" if fw_ver is not None else "firmware unknown"
            capacity = []
            if info.get("max_contacts") is not None:
                capacity.append(f"{info['max_contacts']} contacts")
            if info.get("max_channels") is not None:
                capacity.append(f"{info['max_channels']} channels")
            suffix = f" ({', '.join(capacity)})" if capacity else ""
            return f"Companion device info: {model} {version_label}{suffix}."
        if kind == "advert":
            return (
                "Companion advert received from "
                f"{self._short_companion_id(decoded_msg.get('pubkey'))}."
            )
        if kind == "new_advert":
            advert = decoded_msg.get("advert") or {}
            label = advert.get("adv_name") or self._short_companion_id(
                advert.get("public_key")
            )
            return (
                "Companion advert discovered: "
                f"{label} [{self._short_companion_id(advert.get('public_key'))}]."
            )
        if kind == "send_confirmed":
            return (
                "Companion send confirmed"
                f" (ack={decoded_msg.get('ack_code')}, rtt={decoded_msg.get('round_trip_ms')}ms)."
            )
        if kind == "log_data":
            return "Companion log data received."

        return f"Companion event: {kind}."

    def _observe_companion_node(self, frame: Dict[str, Any]) -> None:
        kind = frame.get("companion_kind")
        if kind == "contact_msg" and frame.get("sender_pubkey_prefix"):
            self.routing_activity.observe_node("MeshCore", frame["sender_pubkey_prefix"], message=True)
        elif kind == "advert" and frame.get("pubkey"):
            self.routing_activity.observe_node("MeshCore", frame["pubkey"], advert_at=time.time())
        elif kind in {"contact_info", "new_advert"}:
            contact = frame.get("contact") if kind == "contact_info" else frame.get("advert")
            if contact and contact.get("public_key"):
                self.routing_activity.observe_node(
                    "MeshCore", contact["public_key"], name=contact.get("adv_name"),
                    advert_at=(contact.get("last_advert") or 0) if kind == "contact_info" else time.time(),
                )

    def _update_companion_health(self, decoded_msg: Dict[str, Any]) -> None:
        if self.health_monitor.get_component_health("external") is None:
            return

        kind = decoded_msg.get("companion_kind")
        if kind == "self_info":
            info = decoded_msg.get("self_info") or {}
            label = info.get("name") or self._short_companion_id(
                info.get("public_key")
            )
            details = {
                "companion_name": info.get("name"),
                "companion_public_key": info.get("public_key"),
                "companion_radio_freq_mhz": info.get("radio_freq"),
                "companion_radio_bw_khz": info.get("radio_bw"),
            }
            self.health_monitor.update_component(
                "external",
                HealthStatus.HEALTHY,
                f"Companion identity: {label}",
                details={
                    key: value
                    for key, value in details.items()
                    if value not in (None, "")
                },
            )
        elif kind == "device_info":
            info = decoded_msg.get("device_info") or {}
            model = info.get("model") or "MeshCore device"
            version = info.get("ver")
            if not version and info.get("fw_ver") is not None:
                version = f"fw {info['fw_ver']}"
            details = {
                "companion_model": info.get("model"),
                "companion_version": info.get("ver"),
                "companion_fw_ver": info.get("fw_ver"),
                "companion_max_contacts": info.get("max_contacts"),
                "companion_max_channels": info.get("max_channels"),
            }
            message = f"Companion device: {model}"
            if version:
                message = f"{message} {version}"
            self.health_monitor.update_component(
                "external",
                HealthStatus.HEALTHY,
                message,
                details={
                    key: value
                    for key, value in details.items()
                    if value not in (None, "")
                },
            )

    def _contacts_poll_loop(self) -> None:
        """Periodically request contacts from MeshCore to surface adverts."""
        self.logger.info(
            "Companion contacts poll loop started (interval=%ss).",
            self._companion_contacts_poll_s,
        )
        while not self.shutdown_event.is_set():
            if not self._is_connected.is_set():
                self.shutdown_event.wait(self.RECONNECT_DELAY_S)
                continue
            try:
                # CMD_GET_CONTACTS (4) with no 'since' param
                self._send_companion_command(bytes([4]), "CMD_GET_CONTACTS")
            except Exception as e:
                self.logger.warning("Contacts poll failed: %s", e)
            self.shutdown_event.wait(self._companion_contacts_poll_s)
        self.logger.info("Companion contacts poll loop stopped.")

    def stop(self):
        self.logger.info("Stopping Serial handler...")
        if self.receiver_thread and self.receiver_thread.is_alive():
            self.receiver_thread.join(timeout=2)
        if self.sender_thread and self.sender_thread.is_alive():
            self.sender_thread.join(timeout=5)
        if self._contacts_poll_thread and self._contacts_poll_thread.is_alive():
            self._contacts_poll_thread.join(timeout=2)
        self._close_serial()
        self.logger.info("Serial handler stopped.")

    def _close_serial(self, expected_port: Optional[serial.Serial] = None) -> None:
        with self._lock:
            port = self.serial_port
            if expected_port is not None and port is not expected_port:
                return
            self.serial_port = None
            self._companion_msg_polling = False
            was_connected = self._is_connected.is_set()
            self._is_connected.clear()
            if port and port.is_open:
                port_name = self.config.serial_port
                try:
                    port.close()
                    self.logger.info("Serial port %s closed.", port_name)
                except Exception as e:
                    self.logger.error(
                        "Error closing serial port %s: %s",
                        port_name,
                        e,
                        exc_info=True,
                    )
            if was_connected:
                self.metrics.record_external_disconnection()
                if not self.shutdown_event.is_set():
                    self.routing_activity.record_link("Serial link", False)
                self.health_monitor.update_component("external", HealthStatus.UNHEALTHY, "Disconnected")

    def _serial_receiver_loop(self):
        """Continuously reads from serial using Protocol Handler, translates,
        and queues."""
        self.logger.info("Serial receiver loop started.")
        while not self.shutdown_event.is_set():
            # Placeholder: ACK/event handling logic could be added here
            # --- Connection Check ---
            if not self._is_connected.is_set():
                self.logger.warning(
                    "Serial port %s not connected. "
                    "Attempting reconnect...",
                    self.config.serial_port,
                )
                if self.connect():
                    self.logger.info(
                        "Serial device reconnected on %s",
                        self.config.serial_port,
                    )
                else:
                    self.shutdown_event.wait(self.RECONNECT_DELAY_S)
                    continue

            self.health_monitor.note_alive("external")

            # --- Read and Process Data ---
            advance_companion_queue = False
            try:
                raw_data: Optional[bytes] = None
                decoded_msg: Optional[Dict[str, Any]] = None
                with self._lock:
                    if self.serial_port and self.serial_port.is_open:
                        # Delegate reading to protocol handler
                        raw_data = self.protocol_handler.read(self.serial_port)
                        if raw_data:
                            self.health_monitor.update_component(
                                "external", HealthStatus.HEALTHY, "Serial RX received"
                            )
                    else:
                        self._close_serial()
                        continue

                if raw_data:
                    if self._protocol_name != "companion_radio" or self._companion_debug:
                        self.logger.debug(f"Serial RAW RX: {raw_data!r}")
                    decoded_msg = (
                        self.protocol_handler.decode(raw_data)
                    )
                    self.logger.debug(f"Decoded serial message: {decoded_msg}")

                    if decoded_msg is not None:
                        # Reset failure count on successful decode
                        self._failure_count = 0
                        if self._protocol_name == "companion_radio":
                            self._observe_companion_node(decoded_msg)
                        if decoded_msg.get("internal_only"):
                            kind = decoded_msg.get("companion_kind")
                            self.logger.info(
                                self._format_companion_event(decoded_msg)
                            )
                            self._update_companion_health(decoded_msg)
                            # Handle message polling
                            if kind == "msg_waiting":
                                if not self._companion_msg_polling:
                                    self._companion_msg_polling = self._send_sync_next_message()
                            elif kind == "no_more_messages":
                                self._companion_msg_polling = False
                            continue
                        if self._protocol_name == "companion_radio" and "payload" not in decoded_msg:
                            self.logger.debug("Skipping non-message companion frame.")
                            continue
                        self.routing_activity.record_received(TO_MESHTASTIC)
                        probe_text = decoded_msg.get("payload")
                        if self._protocol_name == "companion_radio":
                            kind = decoded_msg.get("companion_kind")
                            advance_companion_queue = self._companion_msg_polling and kind in {
                                "channel_msg", "contact_msg",
                            }
                            if kind == "channel_msg":
                                self.routing_activity.verification.receive(
                                    TO_MESHTASTIC, probe_text, decoded_msg.get("channel_index", 0),
                                )
                        is_valid, error_msg = (
                            self.validator.validate_external_message(
                                decoded_msg
                            )
                        )
                        if not is_valid:
                            self.logger.warning(
                                f"Invalid external message rejected: {error_msg}"
                            )
                            self.metrics.record_error("external")
                            self.routing_activity.record_issue(
                                TO_MESHTASTIC, "Skipped", "Invalid serial message", text=probe_text,
                            )
                            continue

                        if not self.rate_limiter.check_rate_limit(
                            "serial_receiver"
                        ):
                            self.logger.warning(
                                "Rate limit exceeded for Serial receiver"
                            )
                            self.metrics.record_rate_limit_violation(
                                "serial_receiver"
                            )
                            self.routing_activity.record_issue(
                                TO_MESHTASTIC, "Skipped", "Serial receive rate limit",
                                text=probe_text, category="rate_limited",
                            )
                            continue

                        decoded_msg = self.validator.sanitize_external_message(
                            decoded_msg
                        )

                        dest_meshtastic_id = decoded_msg.get(
                            "destination_meshtastic_id"
                        )
                        payload = decoded_msg.get("payload")
                        payload_json = decoded_msg.get("payload_json")
                        channel_index = decoded_msg.get("channel_index", 0)
                        want_ack = decoded_msg.get("want_ack", False)

                        text_payload_str: Optional[str] = None
                        if isinstance(payload, str):
                            text_payload_str = payload
                        elif payload_json is not None:
                            try:
                                text_payload_str = json.dumps(payload_json)
                            except (TypeError, ValueError) as e:
                                self.logger.error(
                                    f"Failed to serialize payload_json: {e}"
                                )
                        elif payload is not None:
                            text_payload_str = str(payload)

                        self.logger.debug(f"Translation: dest={dest_meshtastic_id}, text={text_payload_str}, channel={channel_index}, want_ack={want_ack}")

                        if dest_meshtastic_id and text_payload_str is not None:
                            if self._channel_pair is not None:
                                meshtastic_channel, meshcore_channel = self._channel_pair
                                if channel_index != meshcore_channel:
                                    self.logger.debug("Message from MeshCore channel %s not queued", channel_index)
                                    self.routing_activity.record_issue(
                                        TO_MESHTASTIC, "Skipped",
                                        f"Serial channel mismatch (expected ch {meshcore_channel})",
                                        text=text_payload_str, category="filtered",
                                    )
                                    continue
                                channel_index = meshtastic_channel

                            meshtastic_msg = {
                                "destination": dest_meshtastic_id,
                                "text": text_payload_str,
                                "channel_index": channel_index,
                                "want_ack": want_ack,
                            }
                            try:
                                self.to_meshtastic_queue.put_nowait(
                                    meshtastic_msg
                                )
                                get_message_logger().log_message(
                                    meshtastic_msg,
                                    "external_to_meshtastic",
                                )
                                payload_size = (
                                    len(text_payload_str.encode("utf-8"))
                                    if text_payload_str
                                    else 0
                                )
                                self.metrics.record_external_received(
                                    payload_size
                                )
                                self.logger.info(
                                    f"Queued message for Meshtastic {dest_meshtastic_id}"
                                )
                            except Full:
                                self.logger.warning(
                                    "Meshtastic queue full; dropping message."
                                )
                                self.metrics.record_dropped("external")
                                self.routing_activity.record_issue(
                                    TO_MESHTASTIC, "Dropped", "Meshtastic send queue full", text=text_payload_str,
                                )
                        else:
                            self.logger.warning(
                                "Decoded serial message missing fields."
                            )
                            self.logger.debug(f"Decoded: {decoded_msg}")
                            self.routing_activity.record_issue(
                                TO_MESHTASTIC, "Skipped", "Serial message missing destination or text", text=probe_text,
                            )
                else:
                    # No data available - sleep briefly to avoid CPU spin
                    self.shutdown_event.wait(0.1)

                # Track decode failures for protocol auto-switching
                if raw_data and decoded_msg is None and self._auto_switch_enabled:
                    self._failure_count += 1
                    if self._failure_count >= self.AUTO_DETECT_FAILURE_THRESHOLD:
                        self._switch_protocol()
                        self._failure_count = 0

            except OSError as e:
                self.logger.error(
                    "Serial error in receiver loop (%s): %s",
                    self.config.serial_port,
                    e,
                )
                self.logger.info("Attempting to reconnect...")
                self._close_serial()
                self.shutdown_event.wait(1)
            except Exception as e:
                self.logger.error(
                    "Unexpected error in serial_receiver_loop: %s",
                    e,
                    exc_info=True,
                )
                self._close_serial()
                self.shutdown_event.wait(self.RECONNECT_DELAY_S / 2)
            finally:
                if advance_companion_queue and not self.shutdown_event.is_set():
                    self._companion_msg_polling = self._send_sync_next_message()

        self.logger.info("Serial receiver loop stopped.")

    def _serial_sender_loop(self):
        """Continuously reads from the queue, encodes, and sends
        messages via Serial."""
        self.logger.info("Serial sender loop started.")
        while not self.shutdown_event.is_set():
            if not self._is_connected.is_set():
                if not self.to_serial_queue.empty():
                    self.routing_activity.record_issue(TO_EXTERNAL, "Waiting", "Serial link disconnected")
                self._is_connected.wait(timeout=1)
                continue

            self.health_monitor.note_alive("external")
            try:
                item: Optional[Dict[str, Any]] = self.to_serial_queue.get(
                    timeout=1
                )
            except Empty:
                continue
            except Exception as e:
                self.logger.error(
                    "Critical error in serial_sender_loop: %s",
                    e,
                    exc_info=True,
                )
                self.shutdown_event.wait(5)
                continue

            defer = False
            try:
                if not item:
                    continue
                encoded_message: Optional[bytes] = None
                handoff_channel = None
                if self._protocol_name == "companion_radio":
                    encoded_message = self._encode_companion_from_meshtastic(
                        item
                    )
                    if encoded_message is None:
                        continue
                    handoff_channel = (
                        self._channel_pair[1] if self._channel_pair is not None else int(item.get("channel_index") or 0)
                    )
                else:
                    encoded_message = self.protocol_handler.encode(item)

                if not encoded_message:
                    self.logger.error(
                        "Failed to encode message for Serial: %s",
                        item,
                    )
                    self.routing_activity.record_issue(
                        TO_EXTERNAL, "Skipped", "Serial encoding failed", text=item.get("payload"),
                    )
                    continue

                log_preview = repr(encoded_message[:50])
                self.logger.info(
                    "Serial TX port %s payload %s",
                    self.config.serial_port,
                    log_preview,
                )

                send_success = False
                serial_error: Optional[Exception] = None
                with self._lock:
                    port = self.serial_port
                    if port and port.is_open:
                        try:
                            port.write(encoded_message)
                            port.flush()
                        except OSError as e:
                            serial_error = e
                        except Exception as e:
                            self.logger.error(
                                "Unexpected error sending Serial message: %s",
                                e,
                                exc_info=True,
                            )
                        else:
                            send_success = True
                            self.health_monitor.update_component(
                                "external", HealthStatus.HEALTHY, "Serial TX sent"
                            )
                    else:
                        self.logger.warning(
                            "Serial port disconnected before send."
                        )
                        self._close_serial()
                        defer = True

                if serial_error is not None:
                    self.logger.error(
                        "Serial error during send (%s): %s.",
                        self.config.serial_port,
                        serial_error,
                    )
                    self._close_serial(port)
                    defer = True

                if send_success:
                    self.routing_activity.record_forward(
                        TO_EXTERNAL, text=item.get("payload"), channel=handoff_channel,
                    )
                    self.metrics.record_external_sent(len(encoded_message))
                    get_message_logger().log_message(item, "meshtastic_to_external")
                elif not defer:
                    self.logger.error(
                        "Failed to send Serial message. Discarding."
                    )
                    self.routing_activity.record_issue(
                        TO_EXTERNAL, "Dropped", "Serial write failed", text=item.get("payload"),
                    )
            except Exception as e:
                self.logger.error(
                    "Critical error in serial_sender_loop: %s",
                    e,
                    exc_info=True,
                )
                self.shutdown_event.wait(5)
            finally:
                if defer and item:
                    try:
                        self.to_serial_queue.put_nowait(item)
                        self.logger.warning(
                            "Serial link dropped; message queued for retry."
                        )
                        self.routing_activity.record_issue(
                            TO_EXTERNAL, "Retrying", "Serial link dropped", text=item.get("payload"),
                        )
                    except Full:
                        self.logger.warning(
                            "Serial queue full; dropping deferred message."
                        )
                        self.metrics.record_dropped("external")
                        self.routing_activity.record_issue(
                            TO_EXTERNAL, "Dropped", "Serial retry queue full", text=item.get("payload"),
                        )
                    self.shutdown_event.wait(self.RECONNECT_DELAY_S / 2)
                self.to_serial_queue.task_done()

        self.logger.info("Serial sender loop stopped.")

    def _encode_companion_from_meshtastic(self, item: Dict[str, Any]) -> Optional[bytes]:
        """Encode Meshtastic-originated messages into MeshCore companion commands."""
        msg_type = item.get("type")
        if msg_type != "meshtastic_message":
            self.logger.debug(
                "Skipping non-text Meshtastic message for companion: %s",
                msg_type,
            )
            self.routing_activity.record_issue(TO_EXTERNAL, "Skipped", "MeshCore companion forwards text only")
            return None

        payload = item.get("payload")
        if not isinstance(payload, str):
            self.logger.warning(
                "Unsupported Meshtastic payload type for companion: %s",
                type(payload),
            )
            self.routing_activity.record_issue(TO_EXTERNAL, "Skipped", "Invalid MeshCore text payload")
            return None

        # CMD_SEND_CHANNEL_TXT_MSG (3)
        txt_type = 0
        channel_idx = int(item.get("channel_index", 0) or 0)
        sender_meshtastic_id = item.get("sender_meshtastic_id")
        sender_display_name = item.get("sender_display_name")
        sender_label = (
            sender_display_name
            if isinstance(sender_display_name, str)
            and sender_display_name.strip()
            else sender_meshtastic_id
        )

        # Preserve the raw text when the upstream message does not carry a
        # sender label; only prepend resolved Meshtastic sender details.
        if isinstance(sender_label, str) and sender_label.strip():
            payload = f"{sender_label}: {payload}"

        if self._channel_pair is not None:
            meshtastic_channel, meshcore_channel = self._channel_pair
            if channel_idx != meshtastic_channel:
                self.logger.debug("Message from Meshtastic channel %s not queued", channel_idx)
                self.routing_activity.record_issue(
                    TO_EXTERNAL, "Skipped",
                    f"Meshtastic channel mismatch (expected ch {meshtastic_channel})",
                    text=item.get("payload"), category="filtered",
                )
                return None
            channel_idx = meshcore_channel

        sender_ts = int(time.time())
        text_bytes = payload.encode("utf-8")
        cmd_payload = bytes([3, txt_type, channel_idx]) + sender_ts.to_bytes(4, "little") + text_bytes

        encoded = self.protocol_handler.encode({"payload": cmd_payload})
        if not encoded:
            self.logger.warning("Failed to encode companion text message.")
            self.routing_activity.record_issue(
                TO_EXTERNAL, "Skipped", "Companion text encoding failed", text=item.get("payload"),
            )
        return encoded
