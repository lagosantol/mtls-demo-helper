# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Base classes shared by every service type."""

from __future__ import annotations

import asyncio
import itertools
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

Emit = Callable[..., None]
PREVIEW_LIMIT = 200


def preview(data: bytes, limit: int = PREVIEW_LIMIT) -> str:
    """Printable, bounded rendering of received or sent bytes for logs."""
    text = data[:limit].decode("utf-8", errors="replace")
    text = "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)
    return text + ("..." if len(data) > limit else "")


@dataclass
class Connection:
    """One authenticated client connection of a service instance."""

    id: int
    peer: str
    common_name: str
    tls_version: str
    cipher: str
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    started: float = field(default_factory=time.monotonic)
    bytes_in: int = 0
    bytes_out: int = 0

    def disconnect(self) -> None:
        self.writer.close()


class Service:
    """Behaviour of one service type; the TLS layer calls handle() per client."""

    type_name = ""

    @classmethod
    def validate_options(cls, options: dict[str, Any]) -> None:
        """Validate service-specific configuration before starting a worker."""

    def __init__(self, name: str, options: dict[str, Any], emit: Emit) -> None:
        self.validate_options(options)
        self.name = name
        self.options = options
        self.emit = emit
        self._connection_ids = itertools.count(1)

    def next_connection_id(self) -> int:
        return next(self._connection_ids)

    async def start(self) -> None:
        """Called once when the listener is ready."""

    async def stop(self) -> None:
        """Called once before the instance exits."""

    async def handle(self, connection: Connection) -> None:
        raise NotImplementedError

    def log(self, message: str, level: str = "info") -> None:
        self.emit("log", level=level, message=message)
