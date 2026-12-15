import threading
import time
from datetime import datetime
from queue import Queue
from unittest.mock import MagicMock
from xml.etree import ElementTree

import pytest

from ammb.config_handler import BridgeConfig
from ammb.history import BridgeHistory
from ammb.route_verification import TO_EXTERNAL, TO_MESHTASTIC
from ammb.routing import RoutingActivity
from ammb.tui import (
    BridgeController,
    BridgeDashboardApp,
    DashboardStore,
    LogEntry,
    build_config_rows,
)


def make_config(**overrides):
    values = {
        "meshtastic_port": "/dev/ttyUSB0",
        "external_transport": "serial",
        "serial_port": "/dev/ttyS0",
        "serial_baud": 9600,
        "serial_protocol": "json_newline",
        "mqtt_broker": None,
        "mqtt_port": None,
        "mqtt_topic_in": None,
        "mqtt_topic_out": None,
        "mqtt_username": None,
        "mqtt_password": None,
        "mqtt_client_id": None,
        "mqtt_qos": None,
        "mqtt_retain_out": None,
        "external_network_id": "meshcore-net",
        "bridge_node_id": "!bridge",
        "queue_size": 100,
        "log_level": "INFO",
        "api_enabled": True,
        "api_host": "127.0.0.1",
        "api_port": 8080,
        "mqtt_tls_enabled": False,
        "mqtt_tls_ca_certs": None,
        "mqtt_tls_insecure": False,
        "companion_handshake_enabled": True,
        "companion_contacts_poll_s": 0,
        "companion_debug": False,
        "serial_auto_switch": True,
    }
    values.update(overrides)
    return BridgeConfig(**values)


class FakeBridge:
    def __init__(self, config):
        self.config = config
        self.external_handler = object()
        self.shutdown_event = threading.Event()
        self.to_meshtastic_queue = Queue()
        self.to_external_queue = Queue()
        self.routing_activity = RoutingActivity()

    def run(self):
        self.shutdown_event.wait(timeout=2)

    def stop(self):
        self.shutdown_event.set()


class BrokenBridge(FakeBridge):
    def __init__(self, config):
        super().__init__(config)
        self.external_handler = None

    def run(self):
        raise AssertionError("run() should not be called")


def test_build_config_rows_redacts_mqtt_password():
    config = make_config(
        external_transport="mqtt",
        serial_port=None,
        serial_baud=None,
        serial_protocol=None,
        mqtt_broker="broker.example",
        mqtt_port=1883,
        mqtt_topic_in="mesh/in",
        mqtt_topic_out="mesh/out",
        mqtt_username="operator",
        mqtt_password="super-secret",
        mqtt_client_id="bridge-client",
    )

    rows = dict(build_config_rows(config))

    assert rows["MQTT Password"] == "configured (hidden)"
    assert rows["MQTT Broker"] == "broker.example:1883"


def test_build_config_rows_redacts_api_token():
    rows = dict(build_config_rows(make_config(api_token="super-secret")))
    assert rows["API Token"] == "configured (hidden)"
    assert "super-secret" not in rows["API Token"]


def test_build_config_rows_show_history_storage_and_retention():
    live = dict(build_config_rows(make_config()))
    retained = dict(build_config_rows(make_config(history_db_file="/tmp/history.sqlite3", history_retention_hours=24)))

    assert live["History"] == "Last hour in memory"
    assert retained["History"] == "/tmp/history.sqlite3"
    assert retained["History Retention"] == "24 h"


def test_build_config_rows_only_show_companion_fields_for_companion_protocol():
    standard_rows = dict(build_config_rows(make_config(serial_protocol="json_newline")))
    companion_rows = dict(
        build_config_rows(
            make_config(
                serial_protocol="companion_radio",
                companion_contacts_poll_s=30,
                companion_debug=True,
            )
        )
    )

    assert "Companion Handshake" not in standard_rows
    assert "Companion Poll" not in standard_rows
    assert "Companion Debug" not in standard_rows
    assert companion_rows["Companion Handshake"] == "enabled"
    assert companion_rows["Companion Poll"] == "30s"
    assert companion_rows["Companion Debug"] == "enabled"


def test_bridge_controller_start_and_stop():
    controller = BridgeController(make_config(), bridge_factory=FakeBridge)

    started, _ = controller.start()

    assert started is True
    for _ in range(20):
        if controller.snapshot().thread_alive:
            break
        time.sleep(0.05)

    snapshot = controller.snapshot()
    assert snapshot.thread_alive is True
    assert snapshot.state == "running"

    stopped, _ = controller.stop(wait=True)

    assert stopped is True
    final_snapshot = controller.snapshot()
    assert final_snapshot.thread_alive is False
    assert final_snapshot.state == "stopped"


def test_bridge_controller_reports_init_failure():
    controller = BridgeController(make_config(), bridge_factory=BrokenBridge)

    started, message = controller.start()

    assert started is False
    assert "initialization failed" in message.lower()
    assert controller.snapshot().state == "error"


def test_bridge_dashboard_app_mounts(monkeypatch):
    config = make_config()
    store = DashboardStore()
    controller = BridgeController(
        config,
        bridge_factory=FakeBridge,
        event_sink=store.add_event,
    )
    app = BridgeDashboardApp(
        config=config,
        controller=controller,
        store=store,
    )

    refresh_calls = []
    interval_calls = []

    monkeypatch.setattr(
        app,
        "refresh_dashboard",
        lambda: refresh_calls.append("refresh"),
    )
    monkeypatch.setattr(
        app,
        "set_interval",
        lambda interval, callback: interval_calls.append((interval, callback)),
    )

    app.on_mount()

    assert app.title == "Akita Mesh Bridge Command Center"
    assert app.sub_title == config.external_transport.upper()
    assert refresh_calls == ["refresh"]
    assert interval_calls == [(1.0, app.refresh_dashboard)]
    assert controller.snapshot().state == "running"

    controller.stop(wait=True)


def test_command_center_log_tail_renders_only_after_content_or_width_changes(monkeypatch):
    config = make_config()
    app = BridgeDashboardApp(config=config, controller=BridgeController(config), store=DashboardStore())
    widget = MagicMock()
    widget.size.width = 80
    monkeypatch.setattr(app, "query_one", lambda *args: widget)
    logs = [LogEntry(datetime.now(), "INFO", "ammb", "Bridge ready")]

    app._sync_logs(logs)
    app._sync_logs(list(logs))
    widget.write.assert_called_once()

    widget.size.width = 70
    app._sync_logs(logs)
    assert widget.clear.call_count == widget.write.call_count == 2


@pytest.mark.asyncio
async def test_history_shortcut_displays_charts_and_link_events():
    config = make_config()
    bridge = FakeBridge(config)
    bridge.history = BridgeHistory()
    bridge.history.count("received_to_external")
    bridge.history.count("forwarded_to_external")
    bridge.history.sample_queues(4, 2)
    bridge.history.record_link("Serial link", True)
    controller = BridgeController(config, bridge_factory=lambda _: bridge)
    app = BridgeDashboardApp(config=config, controller=controller, store=DashboardStore())

    try:
        async with app.run_test(size=(100, 42)) as pilot:
            dashboard = app.screen
            await pilot.press("h")
            screenshot = ElementTree.fromstring(app.export_screenshot())
            rendered = " ".join(" ".join(screenshot.itertext()).split())
            assert "QUEUE DEPTH" in rendered
            assert "TRAFFIC" in rendered
            assert "Serial link connected" in rendered
            assert "Wider bins" not in rendered
            await pilot.press("escape")
            assert app.screen is dashboard
    finally:
        controller.stop(wait=True)


@pytest.mark.asyncio
async def test_dashboard_links_open_views_on_a_small_terminal():
    config = make_config(serial_protocol="companion_radio")
    controller = BridgeController(config, bridge_factory=FakeBridge)
    app = BridgeDashboardApp(config=config, controller=controller, store=DashboardStore())

    try:
        async with app.run_test(size=(80, 24)) as pilot:
            dashboard = app.screen
            banner = app.query_one("#hero")
            for action in ("show_history", "verify_route", "show_nodes"):
                region = banner.region
                x, y = next(
                    (x, y)
                    for y in range(region.y, region.bottom) for x in range(region.x, region.right)
                    if dashboard.get_style_at(x, y).meta.get("@click") == f"app.{action}"
                )
                await pilot.click(banner, offset=(x - region.x, y - region.y))
                assert app.screen is not dashboard
                await pilot.press("escape")
                assert app.screen is dashboard
    finally:
        controller.stop(wait=True)


@pytest.mark.asyncio
async def test_verify_route_records_both_operator_receipts():
    from textual.widgets import Input

    config = make_config(serial_protocol="companion_radio", meshtastic_channel_index=1, meshcore_channel_index=2)
    bridge = FakeBridge(config)
    controller = BridgeController(config, bridge_factory=lambda _: bridge)
    app = BridgeDashboardApp(config=config, controller=controller, store=DashboardStore())
    verification = bridge.routing_activity.verification

    try:
        async with app.run_test(size=(100, 35)) as pilot:
            await pilot.press("v")
            await pilot.click("#verify-start")
            outbound, inbound = verification.snapshot().legs
            receipt = app.query_one("#verify-receipt", Input)
            assert receipt.disabled

            verification.receive(TO_EXTERNAL, outbound.code, 1)
            verification.handoff(TO_EXTERNAL, outbound.code, 2)
            verification.receive(TO_MESHTASTIC, inbound.code, 2)
            verification.handoff(TO_MESHTASTIC, inbound.code, 1)
            app.screen.refresh_results()
            assert not receipt.disabled
            for leg in (outbound, inbound):
                receipt.value = leg.code
                receipt.focus()
                await pilot.press("enter")
            assert all(leg.confirmed_at for leg in verification.snapshot().legs)
            screenshot = ElementTree.fromstring(app.export_screenshot())
            rendered = " ".join(" ".join(screenshot.itertext()).split())
            assert "Both directions confirmed" in rendered
    finally:
        controller.stop(wait=True)


@pytest.mark.asyncio
async def test_dashboard_renders_live_route_outcomes_and_nodes():
    config = make_config(
        serial_protocol="companion_radio", meshtastic_channel_index=1, meshcore_channel_index=2,
    )
    bridge = FakeBridge(config)
    bridge.routing_activity.set_meshtastic_channels({1: "Field"})
    bridge.routing_activity.record_forward(TO_EXTERNAL)
    bridge.routing_activity.record_issue(TO_EXTERNAL, "Skipped", "Meshtastic channel mismatch")
    bridge.routing_activity.observe_node("MeshCore", "ab" * 32, name="Relay", message=True)
    store = DashboardStore()
    controller = BridgeController(config, bridge_factory=lambda _: bridge)
    app = BridgeDashboardApp(config=config, controller=controller, store=store)

    try:
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            for widget in ("#start-button", "#stop-button", "#restart-button", "#reset-button"):
                button = app.query_one(widget)
                assert button.parent.region.contains_region(button.region)
            screenshot = ElementTree.fromstring(app.export_screenshot())
            rendered = " ".join(" ".join(screenshot.itertext()).split())
            assert "Meshtastic ch 1 (Field) ↔ MeshCore ch 2" in rendered
            assert "serial write completed" in rendered
            assert "Meshtastic channel mismatch" in rendered
            assert "Awaiting first forward" in rendered
            await pilot.press("n")
            screenshot = ElementTree.fromstring(app.export_screenshot())
            rendered = " ".join(" ".join(screenshot.itertext()).split())
            assert "Relay" in rendered
            await pilot.press("escape")
    finally:
        controller.stop(wait=True)
