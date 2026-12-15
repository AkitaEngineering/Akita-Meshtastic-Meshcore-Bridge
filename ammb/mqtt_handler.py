# ammb/mqtt_handler.py
"""
Handles interactions with an MQTT broker as the external network interface.
"""

import json
import logging
import threading
import time
from queue import Empty, Full, Queue
from typing import Any, Dict, Optional

# External dependencies
import paho.mqtt.client as paho_mqtt
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import paho.mqtt.enums as paho_enums  # type: ignore[import-not-found]
else:
    paho_enums: Any = None

# Project dependencies
from .config_handler import BridgeConfig
from .health import HealthStatus, get_health_monitor
from .metrics import get_metrics
from .message_logger import get_message_logger
from .observer_mqtt import (
    SeenHashCache,
    first_channel_key,
    is_observer_packet,
    is_observer_status,
    meshtastic_item_to_observer_packet,
    observer_packet_to_bridge_message,
    parse_channel_keys,
    topic_is_observer_control,
)
from .rate_limiter import limiter_from_config
from .route_verification import TO_EXTERNAL, TO_MESHTASTIC
from .routing import RoutingActivity
from .validator import MessageValidator


class MQTTHandler:
    """Manages connection and communication with an MQTT broker."""

    RECONNECT_DELAY_S = 10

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
        self.to_mqtt_queue = from_meshtastic_queue
        self.shutdown_event = shutdown_event
        self.routing_activity = routing_activity or RoutingActivity()

        self.client: Optional[paho_mqtt.Client] = None
        self.publisher_thread: Optional[threading.Thread] = None
        self._mqtt_connected = threading.Event()
        self._is_connected = self._mqtt_connected
        self._lock = threading.Lock()

        # Initialize metrics, health, validator, and rate limiter
        self.metrics = get_metrics()
        self.health_monitor = get_health_monitor()
        self.validator = MessageValidator()
        self.rate_limiter = limiter_from_config(config)
        self._observer_hashes = SeenHashCache()
        self._channel_keys = parse_channel_keys(
            getattr(config, "meshcore_channel_key", None),
            getattr(config, "meshcore_channel_keys", "") or "",
            include_public=bool(
                getattr(config, "meshcore_include_public", True)
            ),
        )
        self._mqtt_payload_format = (
            getattr(config, "mqtt_payload_format", "json") or "json"
        ).lower()
        self._mqtt_origin_name = (
            getattr(config, "mqtt_origin_name", None)
            or config.external_network_id
            or "AMMB"
        )
        self._mqtt_origin_id = getattr(config, "mqtt_origin_id", None) or ""

        if not all(
            [
                config.mqtt_broker,
                config.mqtt_port is not None,
                config.mqtt_topic_in,
                config.mqtt_topic_out,
                config.mqtt_client_id,
                config.mqtt_qos is not None,
                config.mqtt_retain_out is not None,
            ]
        ):
            raise ValueError(
                "MQTT transport selected, but required MQTT "
                "configuration options seem missing."
            )

        self.logger.info("MQTT Handler Initialized.")

    def connect(self) -> bool:
        with self._lock:
            if self.client and self.client.is_connected():
                self._mqtt_connected.set()
                return True

            if self.client:
                try:
                    self.client.reconnect()
                    return True
                except Exception:
                    try:
                        self.client.loop_stop(force=True)
                    except Exception:
                        pass
                    self.client = None
                    self._mqtt_connected.clear()

            try:
                self.client = paho_mqtt.Client(
                    client_id=self.config.mqtt_client_id,
                    protocol=paho_mqtt.MQTTv311,
                    clean_session=True,
                )
                self.logger.info(
                    "Attempting connection to MQTT broker %s:%s...",
                    self.config.mqtt_broker,
                    self.config.mqtt_port,
                )

                self.client.on_connect = self._on_connect
                self.client.on_disconnect = self._on_disconnect
                self.client.on_message = self._on_message
                self.client.on_log = self._on_log

                # TLS/SSL support
                if (
                    hasattr(self.config, "mqtt_tls_enabled")
                    and self.config.mqtt_tls_enabled
                ):
                    import ssl

                    context = ssl.create_default_context()
                    if (
                        hasattr(self.config, "mqtt_tls_ca_certs")
                        and self.config.mqtt_tls_ca_certs
                    ):
                        context.load_verify_locations(
                            self.config.mqtt_tls_ca_certs
                        )
                    if (
                        hasattr(self.config, "mqtt_tls_insecure")
                        and self.config.mqtt_tls_insecure
                    ):
                        context.check_hostname = False
                        context.verify_mode = ssl.CERT_NONE
                    self.client.tls_set_context(context)
                    self.logger.info("MQTT TLS/SSL enabled")

                if self.config.mqtt_username:
                    self.client.username_pw_set(
                        self.config.mqtt_username, self.config.mqtt_password
                    )

                # Ensure configuration values present for mypy
                assert (
                    self.config.mqtt_broker is not None
                    and self.config.mqtt_port is not None
                )
                self.client.connect_async(
                    self.config.mqtt_broker,
                    self.config.mqtt_port,
                    keepalive=60,
                )
                self.client.loop_start()
                self.logger.info("MQTT client network loop started.")
                return True

            except Exception as e:
                self.logger.error(
                    "Error initiating MQTT connection or starting loop: %s",
                    e,
                    exc_info=True,
                )
                if self.client:
                    try:
                        self.client.loop_stop(force=True)
                    except Exception:
                        pass
                self.client = None
                self._mqtt_connected.clear()
                return False

    def start_publisher(self):
        if self.publisher_thread and self.publisher_thread.is_alive():
            return
        self.logger.info("Starting MQTT publisher thread...")
        self.publisher_thread = threading.Thread(
            target=self._mqtt_publisher_loop, daemon=True, name="MQTTPublisher"
        )
        self.publisher_thread.start()

    def stop(self):
        self.logger.info("Stopping MQTT handler...")
        if self.publisher_thread and self.publisher_thread.is_alive():
            self.publisher_thread.join(timeout=5)

        with self._lock:
            if self.client:
                try:
                    self.client.loop_stop(force=True)
                except Exception:
                    pass
                try:
                    self.client.disconnect()
                except Exception:
                    pass
                self.client = None
            self._mqtt_connected.clear()
            self.metrics.record_external_disconnection()
            self.health_monitor.update_component(
                "external", HealthStatus.UNHEALTHY, "Stopped"
            )
        self.logger.info("MQTT handler stopped.")

    # --- MQTT Callbacks (Executed by Paho's Network Thread) ---

    def _on_connect(self, client, userdata, flags, rc, properties=None):
        connack_str = paho_mqtt.connack_string(rc)
        if rc == 0:
            self.logger.info(
                "Successfully connected to MQTT broker: %s (%s)",
                self.config.mqtt_broker,
                connack_str,
            )
            self._mqtt_connected.set()
            self.metrics.record_external_connection()
            self.routing_activity.record_link("MQTT broker", True)
            self.health_monitor.update_component(
                "external", HealthStatus.HEALTHY, "MQTT connected"
            )
            try:
                client.subscribe(
                    self.config.mqtt_topic_in, qos=self.config.mqtt_qos
                )
            except Exception as e:
                self.logger.error("Error during MQTT subscription: %s", e)
        else:
            self.logger.error(
                "MQTT connection failed. Result code: %s - %s",
                rc,
                connack_str,
            )
            self._mqtt_connected.clear()
            self.metrics.record_external_disconnection()
            self.routing_activity.record_link("MQTT broker", False)
            self.health_monitor.update_component(
                "external",
                HealthStatus.UNHEALTHY,
                "Connection failed: %s" % connack_str,
            )

    def _on_disconnect(self, client, userdata, rc, properties=None):
        self._mqtt_connected.clear()
        self.metrics.record_external_disconnection()
        if not self.shutdown_event.is_set():
            self.routing_activity.record_link("MQTT broker", False)
        if rc != 0:
            self.logger.warning(f"Unexpected MQTT disconnection. RC: {rc}")
            self.health_monitor.update_component(
                "external",
                HealthStatus.UNHEALTHY,
                f"Unexpected disconnect: RC {rc}",
            )
        else:
            self.health_monitor.update_component(
                "external", HealthStatus.UNHEALTHY, "Disconnected"
            )

    def _on_log(self, client, userdata, level, buf):
        """MQTT client logging callback."""
        # Only log at DEBUG level to avoid noise
        if level <= paho_mqtt.MQTT_LOG_DEBUG:
            self.logger.debug("MQTT: %s", buf)

    def _normalize_inbound_mqtt(
        self, mqtt_data: Dict[str, Any], topic: str
    ) -> Optional[Dict[str, Any]]:
        """Translate observer JSON into AMMB's external-message schema."""
        if topic_is_observer_control(topic) or is_observer_status(mqtt_data):
            self.logger.debug("Ignoring observer status/control on %s", topic)
            return None

        if not is_observer_packet(mqtt_data):
            return mqtt_data

        packet_hash = str(mqtt_data.get("hash") or "").strip()
        origin_id = str(mqtt_data.get("origin_id") or "").strip()
        if (
            self._mqtt_origin_id
            and origin_id
            and origin_id.lower() == self._mqtt_origin_id.lower()
        ):
            self.logger.debug("Ignoring own observer packet (origin_id match)")
            return None
        if packet_hash and self._observer_hashes.contains(packet_hash):
            self.logger.debug("Ignoring duplicate observer packet %s", packet_hash)
            return None

        dest = "^all"
        channel_index = 0
        if self.config.meshtastic_channel_index is not None:
            channel_index = self.config.meshtastic_channel_index

        converted = observer_packet_to_bridge_message(
            mqtt_data,
            self._channel_keys,
            default_destination=dest,
            default_channel_index=channel_index,
        )
        if converted is None:
            # Not bridgeable text. Remember it so redelivery does not
            # repeat decrypt and debug logging.
            self._remember_observer_hashes([packet_hash])
            return None
        converted_hash = str(converted.get("observer_hash") or packet_hash)
        if (
            converted_hash
            and converted_hash.upper() != packet_hash.upper()
            and self._observer_hashes.contains(converted_hash)
        ):
            return None
        pending = []
        if packet_hash:
            pending.append(packet_hash)
        if converted_hash and converted_hash.upper() not in {
            item.upper() for item in pending
        }:
            pending.append(converted_hash)
        converted["_dedup_hashes"] = pending
        return converted

    def _remember_observer_hashes(self, hashes: Any) -> None:
        for digest in hashes or []:
            self._observer_hashes.remember(str(digest))

    def _on_message(self, client, userdata, msg: paho_mqtt.MQTTMessage):
        try:
            payload_bytes = msg.payload
            if not payload_bytes:
                return

            try:
                payload_str = payload_bytes.decode("utf-8", errors="replace")
                mqtt_data = json.loads(payload_str)
                topic = getattr(msg, "topic", "") or ""

                observer_packet = isinstance(mqtt_data, dict) and is_observer_packet(mqtt_data)
                mqtt_data = self._normalize_inbound_mqtt(mqtt_data, topic)
                if mqtt_data is None:
                    return

                self.routing_activity.record_received(TO_MESHTASTIC)
                if isinstance(mqtt_data, dict):
                    dedup_hashes = list(mqtt_data.get("_dedup_hashes") or [])
                    probe_text = mqtt_data.get("payload")
                else:
                    dedup_hashes = []
                    probe_text = None
                if observer_packet:
                    self.routing_activity.verification.receive(TO_MESHTASTIC, probe_text, None)

                # Validate message
                is_valid, error_msg = self.validator.validate_external_message(
                    mqtt_data
                )
                if not is_valid:
                    self.logger.warning(
                        "Invalid MQTT message rejected: %s",
                        error_msg,
                    )
                    self.metrics.record_error("external")
                    self.routing_activity.record_issue(
                        TO_MESHTASTIC, "Skipped", "Invalid MQTT message", text=probe_text,
                    )
                    self._remember_observer_hashes(dedup_hashes)
                    return

                # Check rate limit. Do not remember the hash: a later
                # delivery should be forwarded once the window opens.
                if not self.rate_limiter.check_rate_limit("mqtt_receiver"):
                    self.logger.warning(
                        "Rate limit exceeded for MQTT receiver"
                    )
                    self.metrics.record_rate_limit_violation("mqtt_receiver")
                    self.routing_activity.record_issue(
                        TO_MESHTASTIC, "Skipped", "MQTT receive rate limit",
                        text=probe_text, category="rate_limited",
                    )
                    return

                # Sanitize message
                mqtt_data = self.validator.sanitize_external_message(mqtt_data)

                dest_meshtastic_id = mqtt_data.get(
                    "destination_meshtastic_id", "^all"
                )
                payload = mqtt_data.get("payload")
                payload_json = mqtt_data.get("payload_json")
                channel_index = mqtt_data.get("channel_index", 0)
                want_ack = mqtt_data.get("want_ack", False)

                text_payload_str = None
                if isinstance(payload, str):
                    text_payload_str = payload
                elif payload_json is not None:
                    try:
                        text_payload_str = json.dumps(payload_json)
                    except Exception:
                        pass
                elif payload is not None:
                    text_payload_str = str(payload)

                if dest_meshtastic_id and text_payload_str is not None:
                    try:
                        parsed_channel = int(channel_index)
                    except (TypeError, ValueError):
                        parsed_channel = 0
                    if parsed_channel < 0 or parsed_channel > 7:
                        parsed_channel = 0
                    meshtastic_msg = {
                        "destination": dest_meshtastic_id,
                        "text": text_payload_str,
                        "channel_index": parsed_channel,
                        "want_ack": bool(want_ack),
                    }
                    try:
                        self.to_meshtastic_queue.put_nowait(meshtastic_msg)
                        get_message_logger().log_message(
                            meshtastic_msg, "external_to_meshtastic"
                        )
                        payload_size = (
                            len(text_payload_str.encode("utf-8"))
                            if text_payload_str
                            else 0
                        )
                        self.metrics.record_external_received(payload_size)
                        self._remember_observer_hashes(dedup_hashes)
                        self.logger.info(
                            "Queued MQTT message for %s",
                            dest_meshtastic_id,
                        )
                    except Full:
                        self.logger.warning("Meshtastic send queue full.")
                        self.metrics.record_dropped("external")
                        self.routing_activity.record_issue(
                            TO_MESHTASTIC, "Dropped", "Meshtastic send queue full", text=text_payload_str,
                        )
                else:
                    self.routing_activity.record_issue(
                        TO_MESHTASTIC, "Skipped", "MQTT message missing destination or text",
                    )
                    self._remember_observer_hashes(dedup_hashes)
            except Exception as e:
                self.logger.error(f"Error processing MQTT message: {e}")
                self.routing_activity.record_issue(TO_MESHTASTIC, "Skipped", "MQTT message processing failed")

        except Exception as e:
            self.logger.error(f"Critical error in _on_message: {e}")

    def _format_outbound_mqtt(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """Optionally wrap Meshtastic text as observer PACKET JSON."""
        if self._mqtt_payload_format != "observer":
            return item
        channel_key = first_channel_key(self._channel_keys)
        if channel_key is None:
            self.logger.warning(
                "MQTT_PAYLOAD_FORMAT=observer but no MeshCore channel key "
                "is configured; publishing AMMB JSON instead."
            )
            return item
        encoded = meshtastic_item_to_observer_packet(
            item,
            channel_key,
            origin=self._mqtt_origin_name,
            origin_id=self._mqtt_origin_id,
        )
        if encoded is None:
            self.logger.debug(
                "Skipping observer encoding for non-text Meshtastic item"
            )
            return item
        packet_hash = str(encoded.get("hash") or "")
        if packet_hash:
            self._observer_hashes.remember(packet_hash)
        return encoded

    def _mqtt_publisher_loop(self):
        self.logger.info("MQTT publisher loop started.")
        while not self.shutdown_event.is_set():
            if not self._mqtt_connected.is_set():
                if not self.to_mqtt_queue.empty():
                    self.routing_activity.record_issue(TO_EXTERNAL, "Waiting", "MQTT broker disconnected")
                # Paho retries broker outages once its loop is running. A
                # failed client setup has no loop and needs another attempt.
                if self.client is None:
                    self.connect()
                self._mqtt_connected.wait(timeout=self.RECONNECT_DELAY_S / 2)
                continue

            self.health_monitor.note_alive("external")
            try:
                item: Optional[Dict[str, Any]] = self.to_mqtt_queue.get(
                    timeout=1
                )
            except Empty:
                continue
            except Exception as e:
                self.logger.error(
                    "Critical error in mqtt_publisher_loop: %s",
                    e,
                    exc_info=True,
                )
                time.sleep(5)
                continue

            defer = False
            try:
                if not item:
                    continue

                outbound_message = self._format_outbound_mqtt(item)
                payload_str = json.dumps(outbound_message)
                topic = self.config.mqtt_topic_out

                if not topic:
                    self.logger.error(
                        "MQTT_TOPIC_OUT is not configured. Cannot publish."
                    )
                    continue

                qos = self.config.mqtt_qos
                if qos not in [0, 1, 2]:
                    self.logger.error(
                        "Invalid MQTT_QOS (%s); using QoS 0.",
                        qos,
                    )
                    qos = 0

                with self._lock:
                    if self.client and self.client.is_connected():
                        result = self.client.publish(
                            topic,
                            payload=payload_str,
                            qos=qos,
                            retain=self.config.mqtt_retain_out,
                        )
                        if result.rc != paho_mqtt.MQTT_ERR_SUCCESS:
                            self.logger.error(
                                "MQTT publish rejected: %s", result.rc
                            )
                            if result.rc == paho_mqtt.MQTT_ERR_NO_CONN:
                                defer = True
                            else:
                                self.metrics.record_error("external")
                                self.metrics.record_dropped("external")
                                self.routing_activity.record_issue(
                                    TO_EXTERNAL, "Dropped", "MQTT client rejected publish", text=item.get("payload"),
                                )
                        else:
                            observer_text = (
                                item.get("payload") if is_observer_packet(outbound_message) else None
                            )
                            self.routing_activity.record_forward(
                                TO_EXTERNAL, text=observer_text, channel=item.get("channel_index", 0),
                            )
                            if self._mqtt_payload_format == "observer" and observer_text is None:
                                self.routing_activity.verification.record_issue(
                                    TO_EXTERNAL, item.get("payload"),
                                    "Observer encoding failed. The MQTT client accepted AMMB JSON instead.",
                                )
                            self.metrics.record_external_sent(
                                len(payload_str.encode("utf-8"))
                            )
                            get_message_logger().log_message(
                                item, "meshtastic_to_external"
                            )
                    else:
                        defer = True

            except Exception as e:
                self.logger.error("Error during MQTT publish: %s", e)
                self.metrics.record_error("external")
                self.metrics.record_dropped("external")
                self.routing_activity.record_issue(
                    TO_EXTERNAL, "Dropped", "MQTT publish failed", text=item.get("payload"),
                )
            finally:
                if defer and item:
                    self._mqtt_connected.clear()
                    try:
                        self.to_mqtt_queue.put_nowait(item)
                        self.logger.warning(
                            "MQTT link dropped; message queued for retry."
                        )
                        self.routing_activity.record_issue(
                            TO_EXTERNAL, "Retrying", "MQTT link dropped", text=item.get("payload"),
                        )
                    except Full:
                        self.logger.warning(
                            "MQTT queue full; dropping deferred message."
                        )
                        self.metrics.record_dropped("external")
                        self.routing_activity.record_issue(
                            TO_EXTERNAL, "Dropped", "MQTT retry queue full", text=item.get("payload"),
                        )
                    self.shutdown_event.wait(self.RECONNECT_DELAY_S / 2)
                self.to_mqtt_queue.task_done()

        self.logger.info("MQTT publisher loop stopped.")
