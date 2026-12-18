# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""AMQTT-backed MQTT broker service on the shared mutual-TLS listener."""

from __future__ import annotations

import asyncio
import logging
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from amqtt.broker import Broker, BrokerContext
from amqtt.contexts import Action, BaseContext
from amqtt.events import BrokerEvents
from amqtt.mqtt.protocol.broker_handler import BrokerProtocolHandler
from amqtt.plugins.base import BaseAuthPlugin, BasePlugin, BaseTopicPlugin
from amqtt.session import Session
from cryptography import x509
from cryptography.x509.oid import NameOID

from mtls_demo_helper.services.base import Connection, Emit, Service, preview

_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_MODES = {"generic", "aws", "azure"}
MAX_ADMIN_PAYLOAD = 65536


def _service_log(context: BaseContext, message: str, level: str = "info") -> None:
    broker = getattr(context, "_broker_instance", None)
    if isinstance(broker, _MqttBroker):
        broker.log_service_event(message, level)
        return
    context.logger.log(getattr(logging, level.upper(), logging.INFO), message)


def _identity(certificate: x509.Certificate) -> str:
    """Extract identity from URI SAN, DNS SAN, or finally the common name."""
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        if uris:
            uri = uris[0]
            parsed_uri = urlsplit(uri)
            identity = parsed_uri.path.rstrip("/").rsplit("/", 1)[-1] if parsed_uri.path else uri.rsplit(":", 1)[-1]
            if _IDENTITY.fullmatch(identity):
                return identity
            raise ValueError("Invalid MQTT identity in URI subject alternative name")
        dns_names = san.get_values_for_type(x509.DNSName)
        if dns_names:
            identity = dns_names[0]
            if _IDENTITY.fullmatch(identity):
                return identity
            raise ValueError("Invalid MQTT identity in DNS subject alternative name")
    except x509.ExtensionNotFound:
        pass

    common_names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not common_names or not _IDENTITY.fullmatch(common_names[0].value):
        raise ValueError("Client certificate has no valid MQTT identity")
    return common_names[0].value


def _topics(identity: str, mode: str) -> tuple[str, str]:
    if mode == "aws":
        return (
            f"$aws/things/{identity}/shadow/update",
            f"$aws/things/{identity}/shadow/update/delta",
        )
    if mode == "azure":
        return (
            f"devices/{identity}/messages/events/",
            f"devices/{identity}/messages/devicebound/",
        )
    return f"device/{identity}/d2c", f"device/{identity}/c2d"


class _CertificateAuthPlugin(BaseAuthPlugin):
    """Bind the MQTT identity to the certificate already authenticated by TLS."""

    async def authenticate(self, *, session: Session) -> bool:
        ssl_object = session.ssl_object
        if ssl_object is None:
            return False
        der_certificate = ssl_object.getpeercert(binary_form=True)
        if not der_certificate:
            return False
        try:
            identity = _identity(x509.load_der_x509_certificate(der_certificate))
        except (ValueError, x509.ExtensionNotFound) as exc:
            _service_log(self.context, f"Rejected MQTT client certificate identity: {exc}", "warning")
            return False

        session.attributes["mtls_demo_helper.identity"] = identity
        session.username = identity
        return True


class _DeviceTopicPlugin(BaseTopicPlugin):
    """Authorize only each certificate identity's exact publish and subscribe topics."""

    @dataclass
    class Config:
        mode: str = "generic"

    def __init__(self, context: BaseContext) -> None:
        super().__init__(context)
        self.mode = str(self._get_config_option("mode", "generic"))

    async def topic_filtering(
        self,
        *,
        session: Session | None = None,
        topic: str | None = None,
        action: Action | None = None,
    ) -> bool:
        identity = session.attributes.get("mtls_demo_helper.identity") if session else None
        if not identity or not topic:
            _service_log(self.context, f"Denied MQTT topic action={action} topic={topic or ''}", "warning")
            return False
        publish_topic, subscribe_topic = _topics(identity, self.mode)
        if action == Action.PUBLISH:
            allowed = topic == publish_topic
        elif action in (Action.SUBSCRIBE, Action.RECEIVE):
            allowed = topic == subscribe_topic
        else:
            allowed = False
        if not allowed:
            _service_log(
                self.context,
                f"Denied MQTT identity={identity} action={action} topic={topic}",
                "warning",
            )
        return allowed


class _BrokerEventPlugin(BasePlugin[BrokerContext]):
    """Log MQTT lifecycle events and schedule delayed per-device echoes."""

    @dataclass
    class Config:
        mode: str = "generic"
        echo_delay: float = 3.0

    def __init__(self, context: BrokerContext) -> None:
        super().__init__(context)
        self.mode = str(self._get_config_option("mode", "generic"))
        self.echo_delay = float(self._get_config_option("echo_delay", 3.0))
        self._echo_tasks: set[asyncio.Task[None]] = set()
        self._known_identities: set[str] = set()

    async def on_broker_client_connected(self, *, client_id: str, client_session: Session) -> None:
        identity = client_session.attributes.get("mtls_demo_helper.identity", "unknown")
        _service_log(self.context, f"MQTT CONNECTED identity={identity} client_id={client_id}")
        if identity in self._known_identities:
            _service_log(self.context, f"MQTT RECONNECT identity={identity}")
        else:
            self._known_identities.add(identity)
            _service_log(self.context, f"MQTT FIRST SEEN identity={identity}")

    async def on_broker_client_disconnected(self, *, client_id: str, client_session: Session) -> None:
        identity = client_session.attributes.get("mtls_demo_helper.identity", "unknown")
        _service_log(self.context, f"MQTT DISCONNECT identity={identity} client_id={client_id}")

    async def on_broker_client_subscribed(self, *, client_id: str, topic: str, qos: int) -> None:
        del qos
        session = self.context.get_session(client_id)
        identity = session.attributes.get("mtls_demo_helper.identity", "unknown") if session else "unknown"
        _service_log(self.context, f"MQTT SUBSCRIBE identity={identity} topic={topic}")

    async def on_broker_message_broadcast(self, *, client_id: str, message: Any) -> None:
        session = self.context.get_session(client_id)
        if session is None:
            return
        identity = session.attributes.get("mtls_demo_helper.identity")
        topic = message.topic
        payload = bytes(message.data or b"")
        _service_log(
            self.context,
            f"MQTT PUBLISH identity={identity or 'unknown'} topic={topic} "
            f"payload={preview(payload)}",
        )
        if not identity or topic != _topics(identity, self.mode)[0]:
            return
        broker = getattr(self.context, "_broker_instance", None)
        if isinstance(broker, _MqttBroker):
            broker.emit_message(identity, topic, payload)
        subscribe_topic = _topics(identity, self.mode)[1]
        _service_log(
            self.context, f"MQTT ECHO SCHEDULED identity={identity} topic={subscribe_topic}"
        )
        task = asyncio.create_task(self._send_echo(identity, subscribe_topic, payload))
        self._echo_tasks.add(task)
        task.add_done_callback(self._echo_task_finished)

    def _echo_task_finished(self, task: asyncio.Task[None]) -> None:
        self._echo_tasks.discard(task)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            _service_log(self.context, f"MQTT echo failed: {error}", "error")

    async def _send_echo(self, identity: str, topic: str, payload: bytes) -> None:
        await asyncio.sleep(self.echo_delay)
        await self.context.broadcast_message(topic, payload, qos=1)
        _service_log(self.context, f"MQTT ECHO SENT identity={identity} topic={topic}")

    async def close(self) -> None:
        for task in tuple(self._echo_tasks):
            task.cancel()
        if self._echo_tasks:
            await asyncio.gather(*self._echo_tasks, return_exceptions=True)
        self._echo_tasks.clear()

    def __getattr__(self, name: str) -> Any:
        if name.startswith("on_"):
            async def ignore_event(**_: Any) -> None:
                return None

            return ignore_event
        raise AttributeError(name)


class _MqttBroker(Broker):
    """AMQTT broker with AWS shadow topic compatibility."""

    def __init__(self, config: dict[str, Any], emit: Emit) -> None:
        self._service_emit = emit
        super().__init__(config)

    def log_service_event(self, message: str, level: str = "info") -> None:
        self._service_emit("log", level=level, message=message)

    def emit_message(self, identity: str, topic: str, payload: bytes) -> None:
        self._service_emit("mqtt_message", identity=identity, topic=topic, payload=preview(payload))

    async def _handle_message_delivery(
        self,
        client_session: Session,
        handler: BrokerProtocolHandler,
        wait_deliver: asyncio.Future[Any],
    ) -> bool:
        app_message = wait_deliver.result()
        await self.plugins_manager.fire_event(
            BrokerEvents.MESSAGE_RECEIVED,
            client_id=client_session.client_id,
            message=app_message,
        )
        if app_message is None:
            return True
        topic = app_message.topic
        if (
            not topic
            or "#" in topic
            or "+" in topic
            or (topic.startswith("$") and not topic.startswith("$aws/"))
        ):
            self.log_service_event(f"Denied invalid MQTT publish topic={topic or ''}", "warning")
            return False
        permitted = await self._topic_filtering(client_session, topic=topic, action=Action.PUBLISH)
        if not permitted:
            return True

        await self.plugins_manager.fire_event(
            BrokerEvents.MESSAGE_BROADCAST,
            client_id=client_session.client_id,
            message=app_message,
        )
        await self._broadcast_message(client_session, topic, app_message.data)
        if app_message.publish_packet and app_message.publish_packet.retain_flag:
            await self.retain_message(client_session, topic, app_message.data, app_message.qos)
        return True


class MqttBrokerService(Service):
    """AMQTT broker behaviour for a service-owned TLS/mTLS listener."""

    type_name = "mqtt"

    @classmethod
    def validate_options(cls, options: dict[str, Any]) -> None:
        unexpected = set(options) - {"mode", "echo_delay"}
        if unexpected:
            raise ValueError(f"mqtt does not accept option(s): {', '.join(sorted(unexpected))}")
        mode = options.get("mode", "generic")
        if not isinstance(mode, str) or mode not in _MODES:
            raise ValueError("mqtt mode must be generic, aws, or azure")
        delay = options.get("echo_delay", 3.0)
        if isinstance(delay, bool) or not isinstance(delay, (int, float)) or delay < 0:
            raise ValueError("mqtt echo_delay must be a finite number greater than or equal to zero")
        try:
            finite_delay = math.isfinite(float(delay))
        except OverflowError:
            finite_delay = False
        if not finite_delay:
            raise ValueError("mqtt echo_delay must be a finite number greater than or equal to zero")

    def __init__(self, name: str, options: dict[str, Any], emit: Emit) -> None:
        super().__init__(name, options, emit)
        self.mode = str(options.get("mode", "generic"))
        self.echo_delay = float(options.get("echo_delay", 3.0))
        self._broker: _MqttBroker | None = None

    async def start(self) -> None:
        if self._broker is not None:
            raise RuntimeError("MQTT broker service is already started")
        config: dict[str, Any] = {
            "listeners": {"default": {"type": "external"}},
            "plugins": {
                "mtls_demo_helper.services.mqtt_broker._CertificateAuthPlugin": {},
                "mtls_demo_helper.services.mqtt_broker._DeviceTopicPlugin": {"mode": self.mode},
                "mtls_demo_helper.services.mqtt_broker._BrokerEventPlugin": {
                    "mode": self.mode,
                    "echo_delay": self.echo_delay,
                },
            },
        }
        broker = _MqttBroker(config, self.emit)
        await broker.start()
        self._broker = broker

    async def stop(self) -> None:
        broker, self._broker = self._broker, None
        if broker is not None:
            await broker.shutdown()

    async def publish_admin(self, identity: str, payload: str) -> str:
        if not isinstance(identity, str) or not _IDENTITY.fullmatch(identity):
            raise ValueError("Invalid MQTT identity")
        if not isinstance(payload, str):
            raise ValueError("MQTT payload must be text")
        try:
            data = payload.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("MQTT payload must be valid UTF-8") from exc
        if len(data) > MAX_ADMIN_PAYLOAD:
            raise ValueError(f"MQTT payload exceeds {MAX_ADMIN_PAYLOAD} bytes")
        broker = self._broker
        if broker is None:
            raise RuntimeError("MQTT broker service is not running")
        topic = _topics(identity, self.mode)[1]
        await broker.internal_message_broadcast(topic, data, qos=1)
        return topic

    async def handle(self, connection: Connection) -> None:
        if self._broker is None:
            raise RuntimeError("MQTT broker service is not started")
        peer = connection.peer
        self.log(f"MQTT transport connected peer={peer}")
        try:
            await self._broker.stream_connected(connection.reader, connection.writer, "default")
        finally:
            self.log(f"MQTT transport disconnected peer={peer}")
