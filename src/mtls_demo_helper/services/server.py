# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The mutual-TLS listener of one service instance."""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mtls_demo_helper.services.base import Connection, Emit, Service
from mtls_demo_helper.tls import create_server_context

HANDSHAKE_TIMEOUT = 10.0


@dataclass
class ServerConfig:
    """Everything a worker process needs; passed as JSON by the service manager."""

    name: str
    type: str
    bind: str
    port: int
    profile: str
    tls_version: str
    certificate: str
    key: str
    trusted_dir: str
    options: dict[str, Any] = field(default_factory=dict)


def _common_name(peer_certificate: dict[str, Any] | None) -> str:
    for rdn in (peer_certificate or {}).get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return str(value)
    return "(no common name)"


def _peer(writer: asyncio.StreamWriter) -> str:
    peer = writer.get_extra_info("peername")
    if isinstance(peer, tuple) and len(peer) >= 2:
        return f"{peer[0]}:{peer[1]}"
    return "unknown"


class TlsServer:
    """Accept TCP clients, authenticate them with mTLS and hand them to the service.

    The TLS context is rebuilt for every connection so changes to the trusted
    client CA list apply to new connections without restarting the instance.
    """

    def __init__(self, config: ServerConfig, service: Service, emit: Emit) -> None:
        self.config = config
        self.service = service
        self.emit = emit
        self.connections: dict[int, Connection] = {}
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    def _context(self) -> ssl.SSLContext:
        trusted = sorted(Path(self.config.trusted_dir).glob("*.crt"))
        return create_server_context(
            Path(self.config.certificate), Path(self.config.key), trusted, self.config.tls_version
        )

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._accept, self.config.bind, self.config.port)
        await self.service.start()
        self.emit("listening", bind=self.config.bind, port=self.config.port)

    async def _accept(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
        peer = _peer(writer)
        self.emit("attempt", peer=peer)
        try:
            await writer.start_tls(self._context(), ssl_handshake_timeout=HANDSHAKE_TIMEOUT)
        except (OSError, ssl.SSLError, TimeoutError, asyncio.CancelledError) as exc:
            self.emit("denied", peer=peer, reason=f"{type(exc).__name__}: {exc}")
            await self._close(writer)
            return
        ssl_object = writer.get_extra_info("ssl_object")
        connection = Connection(
            id=self.service.next_connection_id(),
            peer=peer,
            common_name=_common_name(ssl_object.getpeercert() if ssl_object else None),
            tls_version=ssl_object.version() if ssl_object else "?",
            cipher=(ssl_object.cipher() or ("?",))[0] if ssl_object else "?",
            reader=reader,
            writer=writer,
        )
        self.connections[connection.id] = connection
        self.emit(
            "connect", id=connection.id, peer=peer, common_name=connection.common_name,
            tls_version=connection.tls_version, cipher=connection.cipher,
        )
        reason = "closed by client"
        try:
            await self.service.handle(connection)
        except (OSError, ssl.SSLError, asyncio.IncompleteReadError) as exc:
            reason = f"{type(exc).__name__}: {exc}"
        except asyncio.CancelledError:
            reason = "service stopped"
        finally:
            self.connections.pop(connection.id, None)
            await self._close(writer)
            self.emit(
                "disconnect", id=connection.id, peer=peer, common_name=connection.common_name,
                reason=reason, bytes_in=connection.bytes_in, bytes_out=connection.bytes_out,
                seconds=round(time.monotonic() - connection.started, 3),
            )

    @staticmethod
    async def _close(writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass

    def disconnect(self, connection_id: int) -> bool:
        """Close one client connection; returns False when it is not connected."""
        connection = self.connections.get(connection_id)
        if connection is None:
            return False
        self.emit("log", level="info", message=f"Disconnecting #{connection_id} by administrator request")
        connection.disconnect()
        return True

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
        for connection in list(self.connections.values()):
            connection.disconnect()
        tasks = list(self._tasks)
        if tasks:
            await asyncio.wait(tasks, timeout=5)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()
        await self.service.stop()
