# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Worker process of one service instance.

Started by the service manager with the OpenSSL policy of its profile. It writes
one JSON event per line to stdout and reads JSON commands from stdin
(``disconnect``, ``publish_mqtt``, ``stop``); closing stdin also stops it.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import signal
import sys
import threading
from collections.abc import Sequence
from datetime import datetime, timezone
from typing import Any

from mtls_demo_helper.profiles import get_profile
from mtls_demo_helper.services.registry import REGISTRY
from mtls_demo_helper.services.mqtt_broker import MqttBrokerService
from mtls_demo_helper.services.server import ServerConfig, TlsServer
from mtls_demo_helper.tls import check_policy


def emit(event: str, **fields: Any) -> None:
    record = {"event": event, "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), **fields}
    sys.stdout.write(json.dumps(record) + "\n")
    sys.stdout.flush()


async def run(config: ServerConfig) -> int:
    check_policy(get_profile(config.profile))
    service = REGISTRY[config.type](config.name, config.options, emit)
    server = TlsServer(config, service, emit)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()

    async def publish_mqtt(command: dict[str, Any]) -> None:
        request_id = command.get("request_id")
        try:
            if not isinstance(service, MqttBrokerService):
                raise ValueError("Service is not an MQTT broker")
            topic = await service.publish_admin(command.get("identity"), command.get("payload"))
        except Exception as exc:
            emit("mqtt_publish_result", request_id=request_id, ok=False, error=str(exc))
        else:
            emit("mqtt_publish_result", request_id=request_id, ok=True, topic=topic)

    def read_commands() -> None:
        for line in sys.stdin:
            try:
                command = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(command, dict):
                continue
            if command.get("cmd") == "stop":
                break
            if command.get("cmd") == "disconnect" and isinstance(command.get("id"), int):
                loop.call_soon_threadsafe(server.disconnect, command["id"])
            elif command.get("cmd") == "publish_mqtt":
                loop.call_soon_threadsafe(lambda cmd=command: asyncio.create_task(publish_mqtt(cmd)))
        loop.call_soon_threadsafe(stop.set)

    try:
        await server.start()
    except OSError as exc:
        emit("error", message=f"Cannot listen on {config.bind}:{config.port}: {exc}")
        return 2
    threading.Thread(target=read_commands, daemon=True).start()
    await stop.wait()
    await server.stop()
    emit("stopped")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="mtls-demo-helper service worker (internal)")
    parser.add_argument("--config", required=True, help="Service configuration as JSON")
    args = parser.parse_args(argv)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        config = ServerConfig(**json.loads(args.config))
        return asyncio.run(run(config))
    except Exception as exc:  # reported to the manager instead of a traceback
        emit("error", message=f"{type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
