# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""MQTT broker service tests over a real mutual-TLS listener."""

import asyncio
import socket
import ssl

import pytest
from cryptography.hazmat.primitives import serialization

from mtls_demo_helper.pki.keys import generate_key, write_private_key
from mtls_demo_helper.pki.store import PKIStore
from mtls_demo_helper.profiles import get_profile
from mtls_demo_helper.services.mqtt_broker import MqttBrokerService
from mtls_demo_helper.services.server import ServerConfig, TlsServer


@pytest.fixture
def mqtt_pki(tmp_path):
    profile = get_profile("ecdsa-secp256r1")
    store = PKIStore(tmp_path / "pki")
    store.create_client_ca("lab", profile)
    server_identity = store.ensure_server_identity(profile, ["localhost", "127.0.0.1"])
    client_key = generate_key(profile)
    client_key_path = tmp_path / "device.key"
    client_cert_path = tmp_path / "device.crt"
    write_private_key(client_key_path, client_key)
    public_key = client_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    client_cert_path.write_bytes(
        store.issue_client_certificate("lab", public_key_pem=public_key, common_name="device-1")
    )
    return store, profile, server_identity, client_cert_path, client_key_path


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _mqtt_text(value: str) -> bytes:
    encoded = value.encode("utf-8")
    return len(encoded).to_bytes(2, "big") + encoded


def _mqtt_packet(packet_type: int, flags: int, body: bytes) -> bytes:
    remaining = len(body)
    encoded_length = bytearray()
    while True:
        digit = remaining % 128
        remaining //= 128
        encoded_length.append(digit | (0x80 if remaining else 0))
        if not remaining:
            break
    return bytes(((packet_type << 4) | flags,)) + encoded_length + body


async def _read_packet(reader: asyncio.StreamReader) -> tuple[int, int, bytes]:
    fixed_header = (await reader.readexactly(1))[0]
    multiplier = 1
    remaining = 0
    while True:
        digit = (await reader.readexactly(1))[0]
        remaining += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            break
        multiplier *= 128
    return fixed_header >> 4, fixed_header & 0x0F, await reader.readexactly(remaining)


def _parse_publish(body: bytes) -> tuple[str, int, bytes]:
    topic_size = int.from_bytes(body[:2], "big")
    topic = body[2 : 2 + topic_size].decode("utf-8")
    packet_id = int.from_bytes(body[2 + topic_size : 4 + topic_size], "big")
    return topic, packet_id, body[4 + topic_size :]


@pytest.mark.parametrize("mode", ["generic", "aws", "azure"])
@pytest.mark.asyncio
async def test_mqtt_modes_subscribe_publish_echo_over_mtls(mqtt_pki, mode):
    store, profile, server_identity, client_cert, client_key = mqtt_pki
    events = []
    service = MqttBrokerService(
        "mqtt",
        {"mode": mode, "echo_delay": 0.01},
        lambda *args, **kwargs: events.append((args, kwargs)),
    )
    port = _free_port()
    server = TlsServer(
        ServerConfig(
            name="mqtt",
            type="mqtt",
            bind="127.0.0.1",
            port=port,
            profile=profile.id,
            tls_version="1.3",
            certificate=str(server_identity.certificate),
            key=str(server_identity.key),
            trusted_dir=str(store.trusted_dir),
        ),
        service,
        lambda *args, **kwargs: None,
    )
    await server.start()
    ca = store.data_dir / "server-ca" / profile.id / "ca.crt"
    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(str(client_cert), str(client_key))
    reader = writer = None
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=context, server_hostname="localhost"
        )
        connect_body = _mqtt_text("MQTT") + b"\x04\x02\x00\x0a" + _mqtt_text("device-1")
        writer.write(_mqtt_packet(1, 0, connect_body))
        await writer.drain()
        assert await _read_packet(reader) == (2, 0, b"\x00\x00")

        if mode == "aws":
            publish_topic = "$aws/things/device-1/shadow/update"
            subscribe_topic = "$aws/things/device-1/shadow/update/delta"
        elif mode == "azure":
            publish_topic = "devices/device-1/messages/events/"
            subscribe_topic = "devices/device-1/messages/devicebound/"
        else:
            publish_topic = "device/device-1/d2c"
            subscribe_topic = "device/device-1/c2d"

        invalid_subscribe = b"\x00\x01" + _mqtt_text("device/other/c2d") + b"\x01"
        writer.write(_mqtt_packet(8, 2, invalid_subscribe))
        await writer.drain()
        assert await _read_packet(reader) == (9, 0, b"\x00\x01\x80")

        subscribe = b"\x00\x02" + _mqtt_text(subscribe_topic) + b"\x01"
        writer.write(_mqtt_packet(8, 2, subscribe))
        await writer.drain()
        assert await _read_packet(reader) == (9, 0, b"\x00\x02\x01")

        denied_publish = _mqtt_text("device/other/d2c") + b"\x00\x03denied"
        writer.write(_mqtt_packet(3, 2, denied_publish))
        await writer.drain()
        assert await _read_packet(reader) == (4, 0, b"\x00\x03")
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(_read_packet(reader), 0.05)

        payload = b'{"value":123}'
        publish = _mqtt_text(publish_topic) + b"\x00\x04" + payload
        writer.write(_mqtt_packet(3, 2, publish))
        await writer.drain()
        assert await _read_packet(reader) == (4, 0, b"\x00\x04")
        packet_type, flags, echoed = await asyncio.wait_for(_read_packet(reader), 2)
        assert packet_type == 3 and flags >> 1 & 0x03 == 1
        echo_topic, echo_packet_id, echo_payload = _parse_publish(echoed)
        assert echo_topic == subscribe_topic
        assert echo_payload == payload
        writer.write(_mqtt_packet(4, 0, echo_packet_id.to_bytes(2, "big")))
        await writer.drain()

        reused_publish = _mqtt_text(publish_topic) + b"\x00\x04reused"
        writer.write(_mqtt_packet(3, 2, reused_publish))
        await writer.drain()
        assert await _read_packet(reader) == (4, 0, b"\x00\x04")
        packet_type, flags, echoed = await asyncio.wait_for(_read_packet(reader), 2)
        assert packet_type == 3 and flags >> 1 & 0x03 == 1
        echo_topic, echo_packet_id, echo_payload = _parse_publish(echoed)
        assert echo_topic == subscribe_topic and echo_payload == b"reused"
        writer.write(_mqtt_packet(4, 0, echo_packet_id.to_bytes(2, "big")))
        await writer.drain()

        qos2_publish = _mqtt_text(publish_topic) + b"\x00\x05qos2"
        writer.write(_mqtt_packet(3, 4, qos2_publish))
        await writer.drain()
        assert await _read_packet(reader) == (5, 0, b"\x00\x05")
        writer.write(_mqtt_packet(6, 2, b"\x00\x05"))
        await writer.drain()
        assert await _read_packet(reader) == (7, 0, b"\x00\x05")
        packet_type, flags, echoed = await asyncio.wait_for(_read_packet(reader), 2)
        assert packet_type == 3 and flags >> 1 & 0x03 == 1
        echo_topic, echo_packet_id, echo_payload = _parse_publish(echoed)
        assert echo_topic == subscribe_topic and echo_payload == b"qos2"
        writer.write(_mqtt_packet(4, 0, echo_packet_id.to_bytes(2, "big")))
        await writer.drain()

        writer.write(_mqtt_packet(12, 0, b""))
        await writer.drain()
        assert await _read_packet(reader) == (13, 0, b"")

        assert any("MQTT SUBSCRIBE" in kwargs.get("message", "") for _, kwargs in events)
        assert any("MQTT PUBLISH" in kwargs.get("message", "") for _, kwargs in events)
        assert any("MQTT ECHO SENT" in kwargs.get("message", "") for _, kwargs in events)
    finally:
        if writer is not None:
            writer.close()
            await writer.wait_closed()
        await server.stop()


@pytest.mark.parametrize(
    "options,error",
    [
        ({"mode": "other"}, "mode must be generic, aws, or azure"),
        ({"echo_delay": -1}, "finite number"),
        ({"echo_delay": float("inf")}, "finite number"),
        ({"echo_delay": 10**1000}, "finite number"),
        ({"unexpected": True}, "does not accept"),
    ],
)
def test_mqtt_options_are_validated(options, error):
    with pytest.raises(ValueError, match=error):
        MqttBrokerService.validate_options(options)


from test_services import Device, platform as manager_platform, wait_for


@pytest.mark.parametrize(
    "mode,publish_topic,subscribe_topic,other_publish,other_subscribe",
    [
        ("generic", "device/device-1/d2c", "device/device-1/c2d",
         "device/other/d2c", "device/other/c2d"),
        ("aws", "$aws/things/device-1/shadow/update", "$aws/things/device-1/shadow/update/delta",
         "$aws/things/other/shadow/update", "$aws/things/other/shadow/update/delta"),
        ("azure", "devices/device-1/messages/events/", "devices/device-1/messages/devicebound/",
         "devices/other/messages/events/", "devices/other/messages/devicebound/"),
    ],
)
def test_manager_worker_mqtt_modes_over_mtls(
    manager_platform, tmp_path, mode, publish_topic, subscribe_topic, other_publish, other_subscribe
):
    import queue
    import threading

    import paho.mqtt.client as mqtt

    from mtls_demo_helper.config.settings import ServiceSpec

    platform = manager_platform
    port = _free_port()
    platform.add_service(ServiceSpec(
        name="mqtt", type="mqtt", bind="127.0.0.1", port=port,
        profile="ecdsa-secp256r1", tls_version="1.3",
        options={"mode": mode, "echo_delay": 0.1},
    ))
    runtime = platform.manager.runtime("mqtt")
    process = runtime.process
    assert runtime.status == "running" and process is not None and process.poll() is None
    device = Device(platform, tmp_path, "lab", "ecdsa-secp256r1", "device-1")
    ca = platform.store.data_dir / "server-ca" / "ecdsa-secp256r1" / "ca.crt"

    # A TLS peer without a client certificate must never become an MQTT client.
    context = ssl.create_default_context(cafile=str(ca))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as peer:
                peer.sendall(b"\x10\x00")
                peer.recv(1)
    except (OSError, ssl.SSLError):
        pass
    assert wait_for(lambda: any(event["event"] == "denied" for event in runtime.events))
    assert not runtime.clients

    clients = []

    def connect_client():
        connected = threading.Event()
        disconnected = threading.Event()
        subscriptions = queue.Queue()
        messages = queue.Queue()
        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2, client_id="synthetic-mqtt-client",
            protocol=mqtt.MQTTv311, reconnect_on_failure=False,
        )
        client.tls_set(ca_certs=str(ca), certfile=str(device.cert), keyfile=str(device.key))
        client.on_connect = lambda _client, _userdata, _flags, reason, _props: (
            connected.set() if not reason.is_failure else None
        )
        client.on_disconnect = lambda *_args: disconnected.set()
        client.on_subscribe = lambda _client, _userdata, mid, reasons, _props: subscriptions.put((mid, reasons))
        client.on_message = lambda _client, _userdata, message: messages.put((message.topic, message.payload))
        clients.append(client)
        assert client.connect("localhost", port, keepalive=10) == mqtt.MQTT_ERR_SUCCESS
        client.loop_start()
        assert connected.wait(10), list(runtime.logs)
        return client, disconnected, subscriptions, messages

    try:
        client, disconnected, subscriptions, messages = connect_client()
        assert wait_for(lambda: bool(runtime.clients))
        connection_id, connection = next(iter(runtime.clients.items()))
        assert connection["common_name"] == "device-1"
        assert connection["tls_version"] == "TLSv1.3"

        result, mid = client.subscribe(other_subscribe, qos=1)
        assert result == mqtt.MQTT_ERR_SUCCESS
        ack_mid, reasons = subscriptions.get(timeout=10)
        assert ack_mid == mid and len(reasons) == 1 and reasons[0].is_failure

        result, mid = client.subscribe(subscribe_topic, qos=1)
        assert result == mqtt.MQTT_ERR_SUCCESS
        ack_mid, reasons = subscriptions.get(timeout=10)
        assert ack_mid == mid and len(reasons) == 1 and not reasons[0].is_failure

        result = platform.manager.publish_mqtt("mqtt", "device-1", "admin message")
        assert result == subscribe_topic
        assert messages.get(timeout=10) == (subscribe_topic, b"admin message")
        with pytest.raises(ValueError):
            platform.manager.publish_mqtt("mqtt", "../other", "bad")
        with pytest.raises(ValueError):
            platform.manager.publish_mqtt("mqtt", "device-1", "x" * 65537)

        denied = client.publish(other_publish, b"denied", qos=1)
        denied.wait_for_publish(timeout=10)
        assert denied.is_published()
        assert wait_for(lambda: any(
            "Denied MQTT identity=device-1" in log["message"] and other_publish in log["message"]
            for log in runtime.logs
        ))
        with pytest.raises(queue.Empty):
            messages.get(timeout=0.4)

        payload = b'{"value":123}'
        published = client.publish(publish_topic, payload, qos=1)
        published.wait_for_publish(timeout=10)
        assert published.is_published()
        assert messages.get(timeout=10) == (subscribe_topic, payload)
        assert wait_for(lambda: any("MQTT ECHO SENT identity=device-1" in log["message"] for log in runtime.logs))
        assert wait_for(lambda: bool(runtime.snapshot()["mqtt_messages"]))
        message = runtime.snapshot()["mqtt_messages"][-1]
        assert message["event"] == "mqtt_message"
        assert message["identity"] == "device-1" and message["topic"] == publish_topic
        assert message["payload"] == payload.decode() and message["time"]
        assert all(item["payload"] != "denied" for item in runtime.snapshot()["mqtt_messages"])

        binary = b"\x00" + b"x" * 300
        client.publish(publish_topic, binary, qos=1).wait_for_publish(timeout=10)
        assert messages.get(timeout=10) == (subscribe_topic, binary)
        assert wait_for(lambda: runtime.snapshot()["mqtt_messages"][-1]["payload"].endswith("..."))
        safe = runtime.snapshot()["mqtt_messages"][-1]["payload"]
        assert safe.startswith("\\x00") and len(safe) <= 803

        platform.manager.disconnect("mqtt", connection_id)
        assert disconnected.wait(10)
        assert wait_for(lambda: not runtime.clients)
        assert wait_for(lambda: any(
            event["event"] == "disconnect" and event["id"] == connection_id for event in runtime.events
        ))
        client.loop_stop()

        _, second_disconnected, _, _ = connect_client()
        assert wait_for(lambda: any("MQTT RECONNECT identity=device-1" in log["message"] for log in runtime.logs))
        assert wait_for(lambda: bool(runtime.clients))
        platform.stop_service("mqtt")
        assert second_disconnected.wait(10)
        assert process.poll() == 0
        assert runtime.status == "stopped" and not runtime.clients
        with pytest.raises(RuntimeError, match="not running"):
            platform.manager.publish_mqtt("mqtt", "device-1", "after stop")
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
    finally:
        for client in clients:
            client.disconnect()
            client.loop_stop()


def test_mqtt_publish_failures_and_bounded_history(manager_platform, monkeypatch):
    from mtls_demo_helper.config.settings import ServiceSpec
    from mtls_demo_helper.services import manager

    platform = manager_platform
    with pytest.raises(KeyError):
        platform.manager.publish_mqtt("missing", "device-1", "hello")
    non_mqtt = manager.ServiceRuntime(ServiceSpec(
        name="not-mqtt", type="tcp-echo", port=_free_port(), profile="ecdsa-secp256r1",
    ))
    platform.manager._runtimes["not-mqtt"] = non_mqtt
    with pytest.raises(ValueError, match="not an MQTT"):
        platform.manager.publish_mqtt("not-mqtt", "device-1", "hello")
    port = _free_port()
    platform.add_service(ServiceSpec(
        name="mqtt-errors", type="mqtt", bind="127.0.0.1", port=port,
        profile="ecdsa-secp256r1", tls_version="1.3",
    ))
    runtime = platform.manager.runtime("mqtt-errors")
    try:
        for value in (None, 42, "\ud800", "x" * 65537):
            with pytest.raises(ValueError):
                platform.manager.publish_mqtt("mqtt-errors", "device-1", value)
        for identity in ("", "device/other", "+", None):
            with pytest.raises(ValueError):
                platform.manager.publish_mqtt("mqtt-errors", identity, "hello")
        for n in range(manager.MQTT_MESSAGE_HISTORY + 5):
            runtime.apply({"event": "mqtt_message", "identity": "device-1", "topic": "topic", "payload": str(n)})
        messages = runtime.snapshot()["mqtt_messages"]
        assert len(messages) == manager.MQTT_MESSAGE_HISTORY and messages[0]["payload"] == "5"

        monkeypatch.setattr(platform.manager, "_send", lambda *_args: False)
        with pytest.raises(RuntimeError, match="not running"):
            platform.manager.publish_mqtt("mqtt-errors", "device-1", "hello")

        def worker_failure(_runtime, command):
            runtime.apply({"event": "mqtt_publish_result", "request_id": command["request_id"],
                           "ok": False, "error": "broker failed"})
            return True

        monkeypatch.setattr(platform.manager, "_send", worker_failure)
        with pytest.raises(RuntimeError, match="broker failed"):
            platform.manager.publish_mqtt("mqtt-errors", "device-1", "hello")
        monkeypatch.setattr(platform.manager, "_send", lambda *_args: True)
        monkeypatch.setattr(manager, "MQTT_PUBLISH_TIMEOUT", 0.01)
        with pytest.raises(TimeoutError, match="timed out"):
            platform.manager.publish_mqtt("mqtt-errors", "device-1", "hello")
        assert not runtime.mqtt_pending
    finally:
        monkeypatch.undo()
        platform.stop_service("mqtt-errors")


@pytest.mark.asyncio
async def test_mqtt_admin_broadcast_failure_is_propagated(monkeypatch):
    class BrokenBroker:
        async def internal_message_broadcast(self, topic, data, qos):
            raise RuntimeError("broadcast failed")

    service = MqttBrokerService("mqtt", {}, lambda *args, **kwargs: None)
    with pytest.raises(RuntimeError, match="not running"):
        await service.publish_admin("device-1", "hello")
    monkeypatch.setattr(service, "_broker", BrokenBroker())
    with pytest.raises(RuntimeError, match="broadcast failed"):
        await service.publish_admin("device-1", "hello")
