# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""TCP ECHO: send back every byte received."""

from __future__ import annotations

from mtls_demo_helper.services.base import Connection, Service, preview


class TcpEchoService(Service):
    type_name = "tcp-echo"

    async def handle(self, connection: Connection) -> None:
        while True:
            data = await connection.reader.read(4096)
            if not data:
                return
            connection.bytes_in += len(data)
            self.log(f"#{connection.id} {connection.common_name} received {len(data)} bytes: {preview(data)}")
            connection.writer.write(data)
            await connection.writer.drain()
            connection.bytes_out += len(data)
            self.log(f"#{connection.id} {connection.common_name} echoed {len(data)} bytes")
