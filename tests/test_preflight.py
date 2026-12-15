import os
from pathlib import Path

from ammb.preflight import (
    _pi_existing_port_warnings,
    _pi_missing_port_action,
    build_config_summary,
    format_preflight_report,
    run_preflight,
)
from tests.conftest import make_bridge_config


def _write_config(path: Path, body: str) -> Path:
    path.write_text("[DEFAULT]\n" + body, encoding="utf-8")
    return path


def _fake_importer(_module_name):
    return object()


def test_preflight_shows_effective_routes_for_each_transport():
    config = make_bridge_config(meshtastic_channel_index=1, meshcore_channel_index=2)

    def route(**overrides):
        return dict(build_config_summary(config._replace(**overrides)))["Effective route"]

    assert route() == "Meshtastic ch 1 ↔ MeshCore ch 2"
    assert route(meshcore_channel_index=None) == "Meshtastic ↔ MeshCore (keep channel indexes)"
    assert "serial JSON ch 2 → Meshtastic ch 1" in route(serial_protocol="json_newline")
    assert "filtered (raw input uses ch 0)" in route(serial_protocol="raw_serial")
    mqtt_route = route(external_transport="mqtt", mqtt_payload_format="observer")
    assert "MQTT publish (observer)" in mqtt_route
    assert "observer packets → Meshtastic ch 1" in mqtt_route
    assert route(meshtastic_port="") == "Meshtastic disabled (no serial port)"


def test_preflight_redacts_mqtt_password(tmp_path):
    config_path = _write_config(
        tmp_path / "mqtt.ini",
        """
EXTERNAL_TRANSPORT = mqtt
MQTT_BROKER = broker.example
MQTT_PORT = 1883
MQTT_TOPIC_IN = ammb/in
MQTT_TOPIC_OUT = ammb/out
MQTT_USERNAME = operator
MQTT_PASSWORD = super-secret
MQTT_CLIENT_ID = bridge-client
MQTT_QOS = 1
MQTT_RETAIN_OUT = False
MQTT_TLS_ENABLED = True
LOG_LEVEL = INFO
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    summary = dict(build_config_summary(report.config))
    rendered = format_preflight_report(report)

    assert summary["MQTT password"] == "configured (hidden)"
    assert "super-secret" not in rendered


def test_preflight_flags_missing_mqtt_ca_cert_as_error(tmp_path):
    config_path = _write_config(
        tmp_path / "mqtt.ini",
        """
EXTERNAL_TRANSPORT = mqtt
MQTT_BROKER = broker.example
MQTT_PORT = 8883
MQTT_TOPIC_IN = ammb/in
MQTT_TOPIC_OUT = ammb/out
MQTT_CLIENT_ID = bridge-client
MQTT_QOS = 1
MQTT_RETAIN_OUT = False
MQTT_TLS_ENABLED = True
MQTT_TLS_CA_CERTS = /definitely/missing/ca.pem
LOG_LEVEL = INFO
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)

    assert report.ready is False
    assert report.error_count == 1
    assert report.diagnostics[0].title == "MQTT CA certificate missing"


def test_preflight_warns_when_mqtt_certificate_checks_are_disabled(tmp_path):
    config_path = _write_config(
        tmp_path / "mqtt.ini",
        """
EXTERNAL_TRANSPORT = mqtt
MQTT_BROKER = broker.example
MQTT_PORT = 8883
MQTT_TOPIC_IN = ammb/in
MQTT_TOPIC_OUT = ammb/out
MQTT_CLIENT_ID = bridge-client
MQTT_QOS = 1
MQTT_RETAIN_OUT = False
MQTT_TLS_ENABLED = True
MQTT_TLS_INSECURE = True
LOG_LEVEL = INFO
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)

    assert report.ready is True
    assert "MQTT certificate verification disabled" in {
        item.title for item in report.diagnostics
    }


def test_preflight_warns_when_observer_topic_uses_json_format(tmp_path):
    config_path = _write_config(
        tmp_path / "mqtt.ini",
        """
EXTERNAL_TRANSPORT = mqtt
MQTT_BROKER = broker.example
MQTT_PORT = 1883
MQTT_TOPIC_IN = meshcore/+/+/packets
MQTT_TOPIC_OUT = meshcore/SEA/device/packets
MQTT_CLIENT_ID = bridge-client
MQTT_QOS = 0
MQTT_RETAIN_OUT = False
MQTT_PAYLOAD_FORMAT = json
LOG_LEVEL = INFO
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    titles = {item.title for item in report.diagnostics}
    assert "MQTT observer packet format" in titles


def test_preflight_allows_warnings_without_blocking_start(tmp_path):
    config_path = _write_config(
        tmp_path / "serial.ini",
        """
MESHTASTIC_SERIAL_PORT = /dev/definitely-missing-meshtastic
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = /dev/definitely-missing-meshcore
SERIAL_BAUD_RATE = 9600
SERIAL_PROTOCOL = companion_radio
MESSAGE_QUEUE_SIZE = 5
LOG_LEVEL = DEBUG
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    titles = {item.title for item in report.diagnostics}

    assert report.ready is True
    assert report.warning_count >= 4
    assert "Small message queue" in titles
    assert "Verbose logging enabled" in titles
    assert "Meshtastic serial port" in titles
    assert "External serial port" in titles


def test_preflight_checks_meshtastic_port_with_mqtt(tmp_path):
    missing_port = "/dev/ammb-test-missing-radio"
    config_path = _write_config(
        tmp_path / "mqtt.ini",
        f"""
MESHTASTIC_SERIAL_PORT = {missing_port}
EXTERNAL_TRANSPORT = mqtt
MQTT_BROKER = localhost
MQTT_TOPIC_IN = ammb/in
MQTT_TOPIC_OUT = ammb/out
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)

    assert report.ready
    assert any(
        item.title == "Meshtastic serial port" and missing_port in item.detail
        for item in report.diagnostics
    )


def test_linux_preflight_rejects_legacy_com_ports(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr("ammb.config_handler.sys.platform", "linux")
    config_path = _write_config(
        tmp_path / "serial.ini",
        r"""
MESHTASTIC_SERIAL_PORT = com19
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = \\.\COM8
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)

    assert not report.ready
    assert "MESHTASTIC_SERIAL_PORT and SERIAL_PORT" in caplog.text
    assert "python3 -m serial.tools.list_ports -v" in caplog.text


def test_linux_preflight_accepts_serial_simulator_paths(tmp_path):
    simulator_port = tmp_path / "serial-bridge"
    config_path = _write_config(
        tmp_path / "serial.ini",
        f"MESHTASTIC_SERIAL_PORT =\nEXTERNAL_TRANSPORT = serial\nSERIAL_PORT = {simulator_port}\n",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)

    assert report.ready
    assert any(
        item.title == "External serial port" and str(simulator_port) in item.detail
        for item in report.diagnostics
    )


def test_preflight_names_freebsd_callout_devices(tmp_path, monkeypatch):
    monkeypatch.setattr("ammb.preflight.platform.system", lambda: "FreeBSD")
    config_path = _write_config(
        tmp_path / "serial.ini",
        """
MESHTASTIC_SERIAL_PORT = /dev/cuaU0
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = /dev/cuaU1
SERIAL_BAUD_RATE = 115200
SERIAL_PROTOCOL = companion_radio
LOG_LEVEL = INFO
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    actions = " ".join(item.action for item in report.diagnostics)

    assert "/dev/cuaU*" in actions
    assert "/dev/cuau*" in actions


def test_preflight_names_openbsd_callout_devices(tmp_path, monkeypatch):
    monkeypatch.setattr("ammb.preflight.platform.system", lambda: "OpenBSD")
    config_path = _write_config(
        tmp_path / "serial.ini",
        """
MESHTASTIC_SERIAL_PORT = /dev/cuaU0
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = /dev/cuaU1
SERIAL_BAUD_RATE = 115200
SERIAL_PROTOCOL = companion_radio
LOG_LEVEL = INFO
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    actions = " ".join(item.action for item in report.diagnostics)

    assert "/dev/cuaU*" in actions
    assert "ucom" in actions


def test_preflight_reports_netbsd_callout_devices_and_permissions(tmp_path, monkeypatch):
    usb_port = "/dev/dtyU0"
    uart_port = "/dev/dty00"
    exists = Path.exists
    access = os.access
    monkeypatch.setattr("ammb.preflight.platform.system", lambda: "NetBSD")
    monkeypatch.setattr(Path, "exists", lambda path: (
        str(path) != usb_port and (str(path) == uart_port or exists(path))
    ))
    monkeypatch.setattr(os, "access", lambda path, mode: (
        str(path) != uart_port and access(path, mode)
    ))
    config_path = _write_config(
        tmp_path / "serial.ini",
        f"""
MESHTASTIC_SERIAL_PORT = {usb_port}
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = {uart_port}
SERIAL_BAUD_RATE = 115200
SERIAL_PROTOCOL = companion_radio
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    actions = {item.title: item.action for item in report.diagnostics}

    assert "/dev/dtyU*" in actions["Meshtastic serial port"]
    assert "/dev/dty00" in actions["Meshtastic serial port"]
    assert "./MAKEDEV ucom0" in actions["Meshtastic serial port"]
    assert "dialer" in actions["External serial port permissions"]
    assert "chmod 0660" in actions["External serial port permissions"]


def test_preflight_pi5_gpio_uart_is_ttyama0(tmp_path, monkeypatch):
    monkeypatch.setattr(
        "ammb.preflight._raspberry_pi_model",
        lambda: "Raspberry Pi 5 Model B Rev 1.0",
    )
    config_path = _write_config(
        tmp_path / "serial.ini",
        """
MESHTASTIC_SERIAL_PORT = /dev/ttyACM9
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = /dev/ttyAMA0
SERIAL_BAUD_RATE = 115200
SERIAL_PROTOCOL = companion_radio
LOG_LEVEL = INFO
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    actions = {
        item.title: item.action for item in report.diagnostics
    }

    assert "dtparam=uart0=on" in actions["External serial port"]
    assert "udev" in actions["Meshtastic serial port"]


def test_preflight_pi5_serial0_is_the_debug_connector():
    findings = _pi_existing_port_warnings(
        "/dev/serial0",
        "External serial port",
        "ttyAMA10",
        "Raspberry Pi 5 Model B Rev 1.0",
    )

    assert findings[0].title == "Raspberry Pi 5 debug UART"
    assert "/dev/ttyAMA0" in findings[0].action


def test_preflight_pi4_missing_gpio_uart_uses_serial0():
    action = _pi_missing_port_action(
        "/dev/serial0",
        "Raspberry Pi 4 Model B Rev 1.5",
    )

    assert action is not None
    assert "enable_uart=1" in action
    assert "/dev/serial0" in action


def test_preflight_pi3_mini_uart_warns():
    findings = _pi_existing_port_warnings(
        "/dev/serial0",
        "External serial port",
        "ttyS0",
        "Raspberry Pi 3 Model B Plus Rev 1.3",
    )

    assert findings[0].title == "Raspberry Pi mini UART"
    assert "disable-bt" in findings[0].action


def test_preflight_pi_usb_port_keeps_generic_advice():
    assert _pi_missing_port_action(
        "/dev/ttyACM0",
        "Raspberry Pi 4 Model B Rev 1.1",
    ) is None


def test_preflight_errors_when_public_api_has_no_token(tmp_path):
    config_path = _write_config(
        tmp_path / "api.ini",
        """
MESHTASTIC_SERIAL_PORT = /dev/ttyUSB0
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = /dev/ttyS0
SERIAL_BAUD_RATE = 115200
SERIAL_PROTOCOL = companion_radio
API_ENABLED = True
API_HOST = 0.0.0.0
API_PORT = 8080
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    titles = {item.title for item in report.diagnostics}

    assert report.ready is False
    assert "API token is not set" in titles


def test_preflight_hides_api_token(tmp_path):
    config_path = _write_config(
        tmp_path / "api.ini",
        """
MESHTASTIC_SERIAL_PORT = /dev/ttyUSB0
EXTERNAL_TRANSPORT = serial
SERIAL_PORT = /dev/ttyS0
SERIAL_BAUD_RATE = 115200
SERIAL_PROTOCOL = json_newline
API_ENABLED = True
API_TOKEN = super-secret-token
""",
    )

    report = run_preflight(str(config_path), importer=_fake_importer)
    summary = dict(build_config_summary(report.config))
    rendered = format_preflight_report(report)

    assert summary["API token"] == "configured (hidden)"
    assert "super-secret-token" not in rendered


def test_preflight_reports_missing_config(tmp_path):
    report = run_preflight(str(tmp_path / "missing.ini"), importer=_fake_importer)

    assert report.ready is False
    assert report.config is None
    assert report.diagnostics[0].title == "Configuration file missing"
