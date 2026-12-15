"""
Preflight diagnostics and redacted configuration summaries for AMMB.
"""

from __future__ import annotations

import importlib
import os
import platform
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Sequence

from .config_handler import BridgeConfig, load_config
from .routing import describe_route


DependencySpec = tuple[str, str]
Importer = Callable[[str], object]


RUNTIME_DEPENDENCIES: tuple[DependencySpec, ...] = (
    ("meshtastic", "meshtastic"),
    ("meshtastic.serial_interface", "meshtastic"),
    ("paho.mqtt.client", "paho-mqtt"),
    ("pubsub", "pypubsub"),
    ("serial", "pyserial"),
    ("cryptography", "cryptography"),
)

TUI_DEPENDENCIES: tuple[DependencySpec, ...] = (
    ("textual", "textual"),
    ("rich", "rich"),
)


@dataclass(frozen=True)
class Diagnostic:
    """Single preflight finding."""

    severity: str
    title: str
    detail: str
    action: str = ""

    @property
    def is_error(self) -> bool:
        return self.severity.lower() == "error"


@dataclass(frozen=True)
class PreflightReport:
    """Operator-friendly startup readiness report."""

    config_path: str
    config: BridgeConfig | None
    diagnostics: tuple[Diagnostic, ...]

    @property
    def ready(self) -> bool:
        return self.config is not None and not any(
            item.is_error for item in self.diagnostics
        )

    @property
    def error_count(self) -> int:
        return sum(1 for item in self.diagnostics if item.is_error)

    @property
    def warning_count(self) -> int:
        return sum(
            1 for item in self.diagnostics
            if item.severity.lower() == "warning"
        )


def check_missing_dependencies(
    dependencies: Iterable[DependencySpec],
    *,
    importer: Importer = importlib.import_module,
) -> list[str]:
    """Return a sorted, de-duplicated list of missing package names."""
    missing: set[str] = set()
    for module_name, package_name in dependencies:
        try:
            importer(module_name)
        except ImportError:
            missing.add(package_name)
    return sorted(missing)


def build_config_summary(config: BridgeConfig) -> list[tuple[str, str]]:
    """Build a redacted summary suitable for CLI output and support bundles."""
    rows = [
        ("Meshtastic port", config.meshtastic_port or "disabled"),
        ("External transport", config.external_transport),
        ("Effective route", describe_route(config)),
        ("External network", config.external_network_id),
        ("Bridge node", config.bridge_node_id),
        ("Queue size", str(config.queue_size)),
        ("Log level", config.log_level),
        ("API", _api_value(config)),
        ("API token", _secret_value(config.api_token)),
        (
            "Rate limit",
            "%s / %ss"
            % (
                config.rate_limit_max_messages or 60,
                config.rate_limit_window_s or 60,
            ),
        ),
        (
            "Message log",
            config.message_log_file or "disabled",
        ),
        (
            "Meshtastic retry on boot",
            _bool_value(config.meshtastic_retry_on_boot),
        ),
    ]

    if config.external_transport == "serial":
        rows.extend(
            [
                ("Serial port", config.serial_port or "not configured"),
                ("Serial baud", str(config.serial_baud or "--")),
                ("Serial protocol", config.serial_protocol or "--"),
                (
                    "Meshtastic channel",
                    _channel_value(config.meshtastic_channel_index),
                ),
                (
                    "MeshCore channel",
                    _channel_value(config.meshcore_channel_index),
                ),
            ]
        )
    else:
        rows.extend(
            [
                (
                    "MQTT broker",
                    f"{config.mqtt_broker or '--'}:{config.mqtt_port or '--'}",
                ),
                ("MQTT topic in", config.mqtt_topic_in or "--"),
                ("MQTT topic out", config.mqtt_topic_out or "--"),
                (
                    "MQTT payload format",
                    getattr(config, "mqtt_payload_format", "json") or "json",
                ),
                ("MQTT client ID", config.mqtt_client_id or "--"),
                ("MQTT username", config.mqtt_username or "anonymous"),
                (
                    "MQTT password",
                    "configured (hidden)" if config.mqtt_password else "not set",
                ),
                (
                    "MQTT QoS",
                    str(config.mqtt_qos if config.mqtt_qos is not None else "--"),
                ),
                ("MQTT retain out", _bool_value(config.mqtt_retain_out)),
                ("MQTT TLS", _bool_value(config.mqtt_tls_enabled)),
                (
                    "MQTT CA certs",
                    config.mqtt_tls_ca_certs or "system/default",
                ),
            ]
        )

    return rows


def run_preflight(
    config_path: str,
    *,
    include_tui: bool = False,
    importer: Importer = importlib.import_module,
) -> PreflightReport:
    """Load config and return diagnostics without opening hardware devices."""
    diagnostics: list[Diagnostic] = []
    normalized_path = os.path.abspath(config_path)

    if not os.path.exists(normalized_path):
        return PreflightReport(
            config_path=normalized_path,
            config=None,
            diagnostics=(
                Diagnostic(
                    "error",
                    "Configuration file missing",
                    f"No config file found at {normalized_path}.",
                    "Copy examples/config.ini.example to config.ini or pass --config.",
                ),
            ),
        )

    config = load_config(normalized_path)
    if config is None:
        return PreflightReport(
            config_path=normalized_path,
            config=None,
            diagnostics=(
                Diagnostic(
                    "error",
                    "Configuration did not validate",
                    "The configuration loader rejected one or more values.",
                    "Review the log output above and update the config file.",
                ),
            ),
        )

    dependencies: Sequence[DependencySpec]
    if include_tui:
        dependencies = RUNTIME_DEPENDENCIES + TUI_DEPENDENCIES
    else:
        dependencies = RUNTIME_DEPENDENCIES
    missing = check_missing_dependencies(dependencies, importer=importer)
    if missing:
        diagnostics.append(
            Diagnostic(
                "error",
                "Missing Python packages",
                ", ".join(missing),
                "Run pip install -r requirements.txt in the project environment.",
            )
        )

    diagnostics.extend(_config_diagnostics(config))

    if not diagnostics:
        diagnostics.append(
            Diagnostic(
                "info",
                "Ready to start",
                "Configuration and runtime package checks passed.",
            )
        )

    return PreflightReport(
        config_path=normalized_path,
        config=config,
        diagnostics=tuple(diagnostics),
    )


def format_preflight_report(report: PreflightReport) -> str:
    """Render a compact terminal report."""
    lines = [
        "AMMB Preflight Report",
        f"Config: {report.config_path}",
        f"Status: {'READY' if report.ready else 'ACTION REQUIRED'}",
    ]

    if report.config is not None:
        lines.append("")
        lines.append("Configuration")
        summary = build_config_summary(report.config)
        label_width = max(len(label) for label, _ in summary)
        for label, value in summary:
            lines.append(f"  {label:<{label_width}}  {value}")

    lines.append("")
    lines.append("Diagnostics")
    for item in report.diagnostics:
        prefix = item.severity.upper()
        lines.append(f"  [{prefix}] {item.title}: {item.detail}")
        if item.action:
            lines.append(f"          Action: {item.action}")

    return "\n".join(lines)


def _config_diagnostics(config: BridgeConfig) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []

    if config.queue_size < 10:
        diagnostics.append(
            Diagnostic(
                "warning",
                "Small message queue",
                f"MESSAGE_QUEUE_SIZE is {config.queue_size}. Bursty links may drop messages.",
                "Use 50 or higher for routine operation.",
            )
        )

    if config.log_level == "DEBUG":
        diagnostics.append(
            Diagnostic(
                "warning",
                "Verbose logging enabled",
                "DEBUG logging can expose payloads and grow logs quickly.",
                "Use INFO or WARNING outside troubleshooting sessions.",
            )
        )

    if not str(config.bridge_node_id).startswith("!"):
        diagnostics.append(
            Diagnostic(
                "warning",
                "Bridge node ID format",
                "BRIDGE_NODE_ID does not look like a Meshtastic node ID.",
                "Use the !aabbccdd style value from meshtastic --info when possible.",
            )
        )

    if config.api_enabled and not config.api_token:
        exposed = config.api_host in {"0.0.0.0", "::"}
        diagnostics.append(
            Diagnostic(
                "error" if exposed else "warning",
                "API token is not set",
                "API_ENABLED is true but API_TOKEN is empty.",
                "Set API_TOKEN before exposing the control API.",
            )
        )

    if config.api_enabled and config.api_host in {"0.0.0.0", "::"}:
        diagnostics.append(
            Diagnostic(
                "warning",
                "API listens on all interfaces",
                "The REST API is exposed on %s:%s."
                % (config.api_host, config.api_port),
                "Bind to 127.0.0.1 unless remote monitoring is intentional.",
            )
        )

    if config.external_transport == "mqtt":
        diagnostics.extend(_mqtt_diagnostics(config))
    diagnostics.extend(_serial_diagnostics(config))

    return diagnostics


def _serial_diagnostics(config: BridgeConfig) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    ports: list[tuple[str, str | None]] = [
        ("Meshtastic serial port", config.meshtastic_port),
    ]
    if config.external_transport == "serial":
        ports.append(("External serial port", config.serial_port))
    pi_model = _raspberry_pi_model()
    for label, port in ports:
        if not port:
            continue
        if not _should_check_local_device_path(port):
            continue
        if not Path(port).exists():
            diagnostics.append(
                Diagnostic(
                    "warning",
                    label,
                    f"{port} does not exist on this machine right now.",
                    _pi_missing_port_action(port, pi_model)
                    or _missing_serial_node_action(),
                )
            )
            continue
        diagnostics.extend(
            _pi_existing_port_warnings(
                port,
                label,
                _resolved_device_name(port),
                pi_model,
            )
        )
        if not os.access(port, os.R_OK | os.W_OK):
            diagnostics.append(
                Diagnostic(
                    "warning",
                    f"{label} permissions",
                    f"{port} is not readable and writable by this user.",
                    _serial_permission_action(),
                )
            )

    if (
        config.external_transport == "serial"
        and config.serial_protocol == "companion_radio"
        and config.serial_baud not in {115200, 57600}
    ):
        diagnostics.append(
            Diagnostic(
                "warning",
                "Companion baud rate",
                f"SERIAL_BAUD_RATE is {config.serial_baud}.",
                "Confirm this matches the MeshCore radio's companion USB setting.",
            )
        )

    return diagnostics


def _mqtt_diagnostics(config: BridgeConfig) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []

    if config.mqtt_topic_in == config.mqtt_topic_out:
        diagnostics.append(
            Diagnostic(
                "warning",
                "MQTT topics are identical",
                "MQTT_TOPIC_IN and MQTT_TOPIC_OUT use the same topic.",
                "Use separate topics to reduce loop and replay risk.",
            )
        )

    payload_format = (
        getattr(config, "mqtt_payload_format", "json") or "json"
    ).lower()
    topic_out = (config.mqtt_topic_out or "").lower()
    if payload_format == "json" and "/packets" in topic_out:
        diagnostics.append(
            Diagnostic(
                "warning",
                "MQTT observer packet format",
                "MQTT_TOPIC_OUT looks like a MeshCore observer packets topic "
                "but MQTT_PAYLOAD_FORMAT is json.",
                "Set MQTT_PAYLOAD_FORMAT = observer so MeshCore clients "
                "receive hashed GRP_TXT packets instead of AMMB JSON.",
            )
        )

    if config.mqtt_tls_enabled:
        if config.mqtt_tls_insecure:
            diagnostics.append(
                Diagnostic(
                    "warning",
                    "MQTT certificate verification disabled",
                    "MQTT_TLS_INSECURE disables broker identity checks.",
                    "Set MQTT_TLS_INSECURE = False for production.",
                )
            )
        if config.mqtt_port == 1883:
            diagnostics.append(
                Diagnostic(
                    "warning",
                    "MQTT TLS port",
                    "TLS is enabled while MQTT_PORT is 1883.",
                    "Confirm the broker expects TLS on this port, or use 8883.",
                )
            )
        if config.mqtt_tls_ca_certs and not Path(config.mqtt_tls_ca_certs).exists():
            diagnostics.append(
                Diagnostic(
                    "error",
                    "MQTT CA certificate missing",
                    f"{config.mqtt_tls_ca_certs} does not exist.",
                    "Fix MQTT_TLS_CA_CERTS or leave it blank for system trust.",
                )
            )
    elif config.mqtt_password:
        diagnostics.append(
            Diagnostic(
                "warning",
                "MQTT credentials without TLS",
                "A password is configured while MQTT TLS is disabled.",
                "Enable MQTT_TLS_ENABLED when credentials cross an untrusted network.",
            )
        )

    return diagnostics


def _should_check_local_device_path(port: str) -> bool:
    if platform.system().lower().startswith("win"):
        return False
    return port.startswith("/dev/")


def _raspberry_pi_model() -> str | None:
    """Return the device-tree model when this host is a Raspberry Pi."""
    try:
        raw = Path("/proc/device-tree/model").read_bytes()
    except OSError:
        return None
    text = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    if not text.startswith("Raspberry Pi"):
        return None
    return text


def _pi_family(model: str) -> str | None:
    """Map a device-tree model to Pi 3, 4, or 5, including 400 and 500."""
    if "Pi 5" in model:
        return "5"
    if "Pi 4" in model:
        return "4"
    if "Pi 3" in model:
        return "3"
    return None


def _is_pi_uart_path(port: str) -> bool:
    return Path(port).name in {
        "serial0",
        "serial1",
        "ttyS0",
        "ttyAMA0",
        "ttyAMA10",
    }


def _resolved_device_name(port: str) -> str:
    try:
        return Path(os.path.realpath(port)).name
    except OSError:
        return Path(port).name


def _pi_missing_port_action(port: str, model: str | None) -> str | None:
    """Explain a missing GPIO UART on Pi 3, 4, or 5."""
    if model is None or not _is_pi_uart_path(port):
        return None
    family = _pi_family(model)
    name = Path(port).name
    if family == "5":
        if name in {"serial0", "ttyAMA10"}:
            return (
                "On a Raspberry Pi 5, /dev/serial0 and /dev/ttyAMA10 are the "
                "debug connector. Add dtparam=uart0=on to "
                "/boot/firmware/config.txt and use /dev/ttyAMA0 for GPIO 14 "
                "and 15. Keep the login console off that UART."
            )
        return (
            "On a Raspberry Pi 5, add dtparam=uart0=on to "
            "/boot/firmware/config.txt and reboot. GPIO 14 and 15 then "
            "appear as /dev/ttyAMA0. Leave the serial console on the debug "
            "connector, and do not set enable_uart=1 for this radio."
        )
    if family in {"3", "4"}:
        return (
            "On a Raspberry Pi "
            + family
            + ", set enable_uart=1 in /boot/firmware/config.txt "
            "(or /boot/config.txt before Bookworm) and remove "
            "console=serial0,115200 from cmdline.txt. The GPIO header is "
            "/dev/serial0. Add dtoverlay=disable-bt so that header uses "
            "the PL011 UART instead of the mini UART."
        )
    return None


def _pi_existing_port_warnings(
    port: str,
    label: str,
    resolved_name: str,
    model: str | None,
) -> list[Diagnostic]:
    """Warn when a configured node is the wrong UART for this Pi."""
    if model is None:
        return []
    family = _pi_family(model)
    name = Path(port).name
    if family == "5" and (
        name in {"serial0", "ttyAMA10"} or resolved_name == "ttyAMA10"
    ):
        return [
            Diagnostic(
                "warning",
                "Raspberry Pi 5 debug UART",
                f"{label} {port} is the Pi 5 debug connector "
                f"({resolved_name}).",
                "Use /dev/ttyAMA0 for GPIO 14 and 15 after "
                "dtparam=uart0=on. Keep the login console off the GPIO UART.",
            )
        ]
    if family in {"3", "4"} and resolved_name.startswith("ttyS"):
        return [
            Diagnostic(
                "warning",
                "Raspberry Pi mini UART",
                f"{label} {port} points at {resolved_name}, the mini UART.",
                "Its baud follows the core clock. Add dtoverlay=disable-bt "
                "so the GPIO header uses the PL011 UART, and keep the "
                "serial login shell disabled.",
            )
        ]
    return []


def _missing_serial_node_action() -> str:
    """Tell the operator how this OS names a missing serial device."""
    system = platform.system().lower()
    if system == "freebsd":
        return (
            "Connect the radio and use the callout device. USB serial "
            "nodes are /dev/cuaU*. UART nodes are /dev/cuau*. devfs "
            "creates the node when the device attaches."
        )
    if system == "openbsd":
        return (
            "Connect the radio and use the callout device /dev/cuaU*. "
            "The node appears when ucom attaches."
        )
    if system == "netbsd":
        return (
            "Use /dev/dtyU* for USB serial or /dev/dty00 for com0 on amd64. "
            "Check dmesg for the unit number. If the node "
            "is missing, run MAKEDEV in /dev (for example, ./MAKEDEV ucom0)."
        )
    return (
        "Connect the device, update the port, or start after udev "
        "creates it."
    )


def _serial_permission_action() -> str:
    """Tell the operator which group can open the serial device."""
    system = platform.system().lower()
    if system == "freebsd":
        return (
            "Add the user to dialer and grant that group access to "
            "cuaU* and cuau* in devfs.rules."
        )
    if system == "openbsd":
        return (
            "Add the user to the dialer group so it can open /dev/cuaU* "
            "callout devices."
        )
    if system == "netbsd":
        return (
            "Add the user to dialer and give that group read/write access "
            "to the configured callout node (chgrp dialer and chmod 0660)."
        )
    return (
        "Add the user to the dialout group "
        "(usermod -a -G dialout), then start a new login."
    )


def _api_value(config: BridgeConfig) -> str:
    if not config.api_enabled:
        return "disabled"
    return f"http://{config.api_host or '127.0.0.1'}:{config.api_port or 8080}"


def _bool_value(value: bool | None) -> str:
    return "enabled" if value else "disabled"


def _secret_value(value: str | None) -> str:
    return "configured (hidden)" if value else "not set"


def _channel_value(value: int | None) -> str:
    return str(value) if value is not None else "all"
