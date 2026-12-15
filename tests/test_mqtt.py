import json
import ssl
import threading
from queue import Queue
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from ammb.mqtt_handler import MQTTHandler
from ammb.mqtt_async_handler import MQTTAsyncHandler
from ammb.route_verification import TO_EXTERNAL
from tests.conftest import make_bridge_config


def _mqtt_config(**overrides):
    values = {
        "external_transport": "mqtt",
        "serial_port": None,
        "serial_baud": None,
        "serial_protocol": None,
        "mqtt_broker": "localhost",
        "mqtt_port": 1883,
        "mqtt_topic_in": "ammb/in",
        "mqtt_topic_out": "ammb/out",
        "mqtt_client_id": "ammb-test",
        "mqtt_qos": 0,
        "mqtt_retain_out": False,
        "mqtt_username": None,
        "mqtt_password": None,
    }
    values.update(overrides)
    return make_bridge_config(**values)


@pytest.fixture
def mqtt_handler():
    to_mesh = Queue()
    from_mesh = Queue()
    shutdown = threading.Event()
    handler = MQTTHandler(
        _mqtt_config(), to_mesh, from_mesh, shutdown
    )
    return handler, to_mesh, from_mesh, shutdown


def test_mqtt_message_is_queued_for_meshtastic(mqtt_handler):
    handler, to_mesh, _from_mesh, _shutdown = mqtt_handler
    msg = SimpleNamespace(
        payload=json.dumps(
            {
                "destination_meshtastic_id": "!abcd1234",
                "payload": "hello mesh",
                "channel_index": 1,
            }
        ).encode("utf-8")
    )

    handler._on_message(None, None, msg)

    queued = to_mesh.get_nowait()
    assert queued["destination"] == "!abcd1234"
    assert queued["text"] == "hello mesh"
    assert queued["channel_index"] == 1


@pytest.mark.parametrize("include_public", [True, False])
def test_verify_route_observer_publish_requires_observer_encoding(include_public):
    config = _mqtt_config(
        mqtt_payload_format="observer", meshcore_include_public=include_public, meshtastic_channel_index=1,
    )
    to_mesh, from_mesh, shutdown = Queue(), Queue(), threading.Event()
    handler = MQTTHandler(config, to_mesh, from_mesh, shutdown)
    verification = handler.routing_activity.verification
    verification.start(1, None)
    outbound, inbound = verification.snapshot().legs

    handler._on_message(None, None, SimpleNamespace(payload=json.dumps({
        "type": "PACKET", "decoded": {"text": inbound.code, "sender": "Relay"},
    }).encode()))
    queued = to_mesh.get_nowait()
    assert queued["channel_index"] == 1
    assert verification.snapshot().legs[1].arrived_at is not None
    assert "yet to hand off" in verification.confirm(inbound.code)

    client = MagicMock()
    client.is_connected.return_value = True

    def publish(*args, **kwargs):
        shutdown.set()
        return SimpleNamespace(rc=0)

    client.publish.side_effect = publish
    handler.client = client
    handler._mqtt_connected.set()
    verification.receive(TO_EXTERNAL, outbound.code, 1)
    from_mesh.put({"type": "meshtastic_message", "payload": outbound.code, "channel_index": 1})
    handler._mqtt_publisher_loop()

    leg = verification.snapshot().legs[0]
    assert leg.confirmed_at is None
    assert bool(leg.handed_off_at) is include_public
    if not include_public:
        assert "Observer encoding failed" in leg.issue


def test_mqtt_invalid_payload_is_rejected(mqtt_handler):
    handler, to_mesh, _from_mesh, _shutdown = mqtt_handler
    msg = SimpleNamespace(payload=b"not-json")

    handler._on_message(None, None, msg)

    assert to_mesh.empty()


@pytest.mark.asyncio
async def test_legacy_async_mqtt_passes_tls_context_to_client():
    handler = MQTTAsyncHandler("localhost", 8883, "ammb/in", "ammb/out", tls=True)
    with patch("ammb.mqtt_async_handler.Client") as client:
        client.return_value.connect = AsyncMock()
        await handler.connect()

    context = client.call_args.kwargs["tls_context"]
    assert context.check_hostname
    assert context.verify_mode == ssl.CERT_REQUIRED
    client.return_value.connect.assert_awaited_once()


def test_mqtt_rate_limit_drops_excess_messages():
    config = _mqtt_config(
        rate_limit_max_messages=1,
        rate_limit_window_s=60.0,
    )
    to_mesh = Queue()
    handler = MQTTHandler(
        config, to_mesh, Queue(), threading.Event()
    )
    msg = SimpleNamespace(
        payload=json.dumps(
            {
                "destination_meshtastic_id": "!abcd1234",
                "payload": "one",
            }
        ).encode("utf-8")
    )

    handler._on_message(None, None, msg)
    handler._on_message(None, None, msg)

    assert to_mesh.qsize() == 1


def test_mqtt_publish_no_conn_requeues_message(mqtt_handler):
    handler, _to_mesh, from_mesh, shutdown = mqtt_handler
    client = MagicMock()
    client.is_connected.return_value = True
    handler.client = client
    handler._mqtt_connected.set()
    from_mesh.put({"type": "meshtastic_message", "payload": "keep"})

    def _reject(*_args, **_kwargs):
        shutdown.set()
        import paho.mqtt.client as paho_mqtt

        return SimpleNamespace(rc=paho_mqtt.MQTT_ERR_NO_CONN)

    client.publish.side_effect = _reject
    handler._mqtt_publisher_loop()

    recovered = from_mesh.get_nowait()
    assert recovered["payload"] == "keep"
    assert not handler._mqtt_connected.is_set()


def test_mqtt_publisher_sends_json_payload(mqtt_handler):
    handler, _to_mesh, from_mesh, shutdown = mqtt_handler
    handler.metrics = MagicMock()
    client = MagicMock()
    client.is_connected.return_value = True
    handler.client = client
    handler._mqtt_connected.set()
    from_mesh.put(
        {
            "type": "meshtastic_message",
            "payload": "ping",
        }
    )

    def _stop_after_first(*_args, **_kwargs):
        shutdown.set()
        return SimpleNamespace(rc=0)

    client.publish.side_effect = _stop_after_first
    handler._mqtt_publisher_loop()

    client.publish.assert_called_once()
    topic, kwargs = client.publish.call_args[0][0], client.publish.call_args[1]
    if not kwargs:
        kwargs = {
            "payload": client.publish.call_args[0][1],
        }
    assert topic == "ammb/out"
    payload = kwargs.get("payload")
    if payload is None:
        payload = client.publish.call_args[0][1]
    decoded = json.loads(payload)
    assert decoded["payload"] == "ping"
    handler.metrics.record_external_sent.assert_called_once()
    assert TO_EXTERNAL in handler.routing_activity.snapshot().forwarded
    assert from_mesh.unfinished_tasks == 0


def test_mqtt_connect_configures_tls():
    config = _mqtt_config(mqtt_tls_enabled=True, mqtt_tls_insecure=True)
    handler = MQTTHandler(
        config, Queue(), Queue(), threading.Event()
    )
    fake_client = MagicMock()
    fake_client.is_connected.return_value = False

    with patch("ammb.mqtt_handler.paho_mqtt.Client", return_value=fake_client):
        assert handler.connect() is True

    fake_client.tls_set_context.assert_called_once()
    fake_client.connect_async.assert_called_once()
    fake_client.loop_start.assert_called_once()
    handler.stop()


def test_mqtt_retries_when_initial_client_setup_failed(mqtt_handler):
    handler, _to_mesh, _from_mesh, shutdown = mqtt_handler
    with patch.object(handler, "connect") as connect:
        def stop_after_retry():
            shutdown.set()
            return False
        connect.side_effect = stop_after_retry
        handler.RECONNECT_DELAY_S = 0.01
        handler._mqtt_publisher_loop()
    connect.assert_called_once()


def test_mqtt_connection_state_is_exposed_to_api(mqtt_handler):
    handler, *_ = mqtt_handler
    handler._on_connect(MagicMock(), None, {}, 0)
    assert handler._is_connected.is_set()
    handler._on_disconnect(None, None, 1)
    assert not handler._is_connected.is_set()


def test_rejected_publish_is_not_counted_as_sent(mqtt_handler):
    import paho.mqtt.client as mqtt

    handler, _to_mesh, from_mesh, shutdown = mqtt_handler
    handler.metrics = MagicMock()
    handler.client = MagicMock()
    handler.client.is_connected.return_value = True
    handler._mqtt_connected.set()
    from_mesh.put({"payload": "test"})

    def reject(*args, **kwargs):
        shutdown.set()
        return SimpleNamespace(rc=mqtt.MQTT_ERR_QUEUE_SIZE)

    handler.client.publish.side_effect = reject
    handler._mqtt_publisher_loop()
    handler.metrics.record_external_sent.assert_not_called()
    handler.metrics.record_dropped.assert_called_once_with("external")
    handler.metrics.record_error.assert_called_once_with("external")
    routing = handler.routing_activity.snapshot()
    assert TO_EXTERNAL not in routing.forwarded
    assert routing.issues[TO_EXTERNAL].reason == "MQTT client rejected publish"
    assert handler._mqtt_connected.is_set()
    assert from_mesh.empty()
    assert from_mesh.unfinished_tasks == 0
