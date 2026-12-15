# ammb/bridge.py
"""
Main Bridge orchestrator class.
"""

import logging
import threading
import time
from queue import Queue
from typing import Any, Optional, Union

from .api import BridgeAPIServer
from .config_handler import BridgeConfig
from .health import HealthStatus, get_health_monitor
from .history import BridgeHistory
from .meshcore_handler import MeshcoreHandler
from .meshtastic_handler import MeshtasticHandler
from .message_logger import configure_message_logger
from .metrics import get_metrics
from .mqtt_handler import MQTTHandler
from .routing import RoutingActivity

ExternalHandler = Union[MeshcoreHandler, MQTTHandler]


class Bridge:
    """Orchestrates the Meshtastic-External Network bridge operation."""

    # Attribute annotations for mypy
    to_meshtastic_queue: Queue
    to_external_queue: Queue
    meshtastic_handler: Optional[MeshtasticHandler]
    external_handler: Optional[ExternalHandler]
    handlers: list[Any]
    api_server: Optional[BridgeAPIServer]

    def __init__(self, config: BridgeConfig):
        self.logger = logging.getLogger(__name__)
        self.config = config
        self.shutdown_event = threading.Event()
        self._lifecycle_lock = threading.Lock()
        self._stopped = False
        self.history = BridgeHistory(config.history_db_file, config.history_retention_hours)
        self._history_started = False
        self.routing_activity = RoutingActivity(self.history)

        self.to_meshtastic_queue = Queue(maxsize=config.queue_size)
        self.to_external_queue = Queue(maxsize=config.queue_size)
        self.logger.info(
            "Message queues initialized with max size: %s",
            config.queue_size,
        )

        # Initialize metrics, health, and optional message persistence
        self.metrics = get_metrics()
        self.health_monitor = get_health_monitor()
        self.message_logger = configure_message_logger(
            log_file=config.message_log_file,
            max_file_size_mb=int(config.message_log_max_mb or 10),
            max_backups=int(config.message_log_max_backups or 5),
        )
        self.health_monitor.start_monitoring()

        # Initialize API server if enabled
        self.api_server: Optional[BridgeAPIServer] = None
        if config.api_enabled:
            api_host = config.api_host or "127.0.0.1"
            api_port = int(config.api_port or 8080)
            self.api_server = BridgeAPIServer(
                self, host=api_host, port=api_port
            )

        self.logger.info("Initializing network handlers...")
        self.meshtastic_handler: Optional[MeshtasticHandler] = None
        self.external_handler: Optional[ExternalHandler] = None
        self.handlers: list[object] = []

        try:
            # Only initialize Meshtastic handler if MESHTASTIC_SERIAL_PORT is set
            if config.meshtastic_port and config.meshtastic_port.strip():
                self.meshtastic_handler = MeshtasticHandler(
                    config=config,
                    to_external_queue=self.to_external_queue,
                    from_external_queue=self.to_meshtastic_queue,
                    shutdown_event=self.shutdown_event,
                    routing_activity=self.routing_activity,
                )
                self.handlers.append(self.meshtastic_handler)
                self.health_monitor.register_component(
                    "meshtastic", HealthStatus.UNKNOWN
                )
            else:
                self.meshtastic_handler = None
                self.logger.info("MESHTASTIC_SERIAL_PORT not set; skipping Meshtastic handler initialization.")

            if config.external_transport == "serial":
                self.logger.info("Selected external transport: Serial")
                self.external_handler = MeshcoreHandler(
                    config=config,
                    to_meshtastic_queue=self.to_meshtastic_queue,
                    from_meshtastic_queue=self.to_external_queue,
                    shutdown_event=self.shutdown_event,
                    routing_activity=self.routing_activity,
                )
                self.handlers.append(self.external_handler)
                self.health_monitor.register_component(
                    "external", HealthStatus.UNKNOWN
                )
            elif config.external_transport == "mqtt":
                self.logger.info("Selected external transport: MQTT")
                self.external_handler = MQTTHandler(
                    config=config,
                    to_meshtastic_queue=self.to_meshtastic_queue,
                    from_meshtastic_queue=self.to_external_queue,
                    shutdown_event=self.shutdown_event,
                    routing_activity=self.routing_activity,
                )
                self.handlers.append(self.external_handler)
                self.health_monitor.register_component(
                    "external", HealthStatus.UNKNOWN
                )
            else:
                raise ValueError(
                    "Invalid external_transport configured: "
                    f"{config.external_transport}"
                )

            self.logger.info(
                "All required handlers initialized successfully."
            )

        except Exception as e:
            self.logger.critical(
                "Failed to initialize handlers: %s. Bridge cannot start.",
                e,
                exc_info=True,
            )
            self.stop()
            self.external_handler = None

    def run(self) -> None:
        """Run the bridge until stopped, propagating fatal startup errors."""
        try:
            with self._lifecycle_lock:
                if self.shutdown_event.is_set():
                    return
                self._start()
            # An indefinite Event.wait() can defer SIGTERM on some platforms.
            while not self.shutdown_event.is_set():
                with self._lifecycle_lock:
                    if not self._stopped and self._history_started:
                        self.history.sample_queues(self.to_external_queue.qsize(), self.to_meshtastic_queue.qsize())
                time.sleep(1)
        finally:
            self.stop()

    def _start(self) -> None:
        self.logger.info("Starting AMMB run sequence...")

        if not self.external_handler:
            raise RuntimeError("One or more handlers failed to initialize")

        self.history.start()
        self._history_started = True
        self.logger.info("Attempting initial network connections...")
        if self.meshtastic_handler:
            if not self.meshtastic_handler.connect():
                if self.config.meshtastic_retry_on_boot:
                    self.logger.warning(
                        "Failed to connect to Meshtastic on startup. "
                        "Sender thread will keep retrying."
                    )
                else:
                    raise RuntimeError(
                        "Failed to connect to Meshtastic device on "
                        "startup. Bridge cannot start."
                    )

        if self.shutdown_event.is_set():
            return

        if not self.external_handler.connect():
            handler_type = type(self.external_handler).__name__
            self.logger.warning(
                "Failed to initiate connection for %s initially. "
                "Handler will keep trying in background.",
                handler_type,
            )

        if self.shutdown_event.is_set():
            return

        self.logger.info("Starting handler background tasks/threads...")
        if self.meshtastic_handler:
            self.meshtastic_handler.start_sender()
        if hasattr(self.external_handler, "start_threads"):
            self.external_handler.start_threads()
        elif hasattr(self.external_handler, "start_publisher"):
            self.external_handler.start_publisher()

        # Start API server if enabled
        if self.api_server:
            self.api_server.start()

        self.logger.info(
            "Bridge background tasks started. Running... "
            "(Press Ctrl+C to stop)"
        )

    def stop(self) -> None:
        """Signal shutdown and wait for startup or cleanup already in progress."""
        self.shutdown_event.set()
        with self._lifecycle_lock:
            if self._stopped:
                return
            self._stopped = True
            self._stop_components()

    def _stop_components(self) -> None:
        self.logger.info("Stopping all bridge components...")
        # Stop API server
        if self.api_server:
            try:
                self.api_server.stop()
            except Exception:
                self.logger.exception("Error stopping API server")

        # Stop health monitoring
        self.health_monitor.stop_monitoring()

        self.logger.info("Stopping %s handlers...", len(self.handlers))
        for handler in reversed(self.handlers):
            try:
                handler.stop()
            except Exception as e:
                self.logger.error(
                    f"Error stopping handler: {e}", exc_info=True
                )

        if self._history_started:
            self.history.stop(self.to_external_queue.qsize(), self.to_meshtastic_queue.qsize())
        self.message_logger.stop()
        self.logger.info("Bridge shutdown sequence complete.")
