# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Registry of the available service types."""

from __future__ import annotations

from mtls_demo_helper.services.base import Service
from mtls_demo_helper.services.http import HttpService
from mtls_demo_helper.services.mqtt_broker import MqttBrokerService
from mtls_demo_helper.services.tcp_echo import TcpEchoService

REGISTRY: dict[str, type[Service]] = {
    cls.type_name: cls for cls in (TcpEchoService, HttpService, MqttBrokerService)
}
