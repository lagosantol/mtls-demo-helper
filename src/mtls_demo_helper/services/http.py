# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""A small HTTP request-display service over mTLS."""

from __future__ import annotations

import asyncio
import html
import re
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from mtls_demo_helper.services.base import Connection, Service, preview

MAX_HEADERS = 16384
REQUEST_TIMEOUT = 10.0
REQUEST_LINE = re.compile(r"([^ ]+) ([^ ]+) HTTP/(1\.[01])\Z")
HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


class HttpService(Service):
    type_name = "http"

    @classmethod
    def validate_options(cls, options: dict[str, Any]) -> None:
        if options:
            raise ValueError("http does not accept options")

    async def handle(self, connection: Connection) -> None:
        status = "400 Bad Request"
        body = "Bad Request"
        try:
            raw = await asyncio.wait_for(connection.reader.readuntil(b"\r\n\r\n"), REQUEST_TIMEOUT)
            connection.bytes_in += len(raw)
            if len(raw) > MAX_HEADERS:
                raise ValueError("headers too large")
            lines = raw[:-4].decode("iso-8859-1").split("\r\n")
            match = REQUEST_LINE.fullmatch(lines[0])
            if not match:
                raise ValueError("invalid request line")
            method, target, _ = match.groups()
            headers = []
            for line in lines[1:]:
                name, separator, value = line.partition(":")
                if not separator or not HEADER_NAME.fullmatch(name) or any(
                    ord(c) < 32 and c != "\t" or ord(c) == 127 for c in value
                ):
                    raise ValueError("invalid header")
                headers.append((name, value.strip()))
            if any(ord(c) < 33 or ord(c) == 127 for c in target):
                raise ValueError("invalid target")
            parts = urlsplit(target)
            if parts.scheme or parts.netloc or "#" in target or not target.startswith("/"):
                raise ValueError("invalid target")
            if method != "GET":
                status, body = "405 Method Not Allowed", "Method Not Allowed"
            elif parts.path != "/index.html":
                status, body = "404 Not Found", "Not Found"
            else:
                parameters = parse_qsl(parts.query, keep_blank_values=True, max_num_fields=100)
                self.log(f"#{connection.id} {connection.common_name} HTTP request: {preview(lines[0].encode('utf-8'), MAX_HEADERS)}")
                for name, value in headers:
                    self.log(f"#{connection.id} header: {preview(f'{name}: {value}'.encode('utf-8'), MAX_HEADERS * 4)}")
                for name, value in parameters:
                    self.log(f"#{connection.id} parameter: {preview(f'{name} = {value}'.encode('utf-8'), MAX_HEADERS * 4)}")
                request = html.escape(lines[0])
                header_text = "\n".join(f"{html.escape(k)}: {html.escape(v)}" for k, v in headers)
                parameter_text = "\n".join(f"{html.escape(k)} = {html.escape(v)}" for k, v in parameters)
                body = (f"<!doctype html><html><body><h1>HTTP request</h1><pre>{request}</pre>"
                        f"<h2>Headers</h2><pre>{header_text}</pre>"
                        f"<h2>Parameters</h2><pre>{parameter_text}</pre></body></html>")
                status = "200 OK"
        except (ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError) as exc:
            if isinstance(exc, asyncio.IncompleteReadError):
                connection.bytes_in += len(exc.partial)
            self.log(f"#{connection.id} {connection.common_name} invalid HTTP request: {exc}")

        payload = body.encode("utf-8")
        extra = "Allow: GET\r\n" if status.startswith("405 ") else ""
        response = (f"HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(payload)}\r\nConnection: close\r\n{extra}\r\n").encode("ascii") + payload
        connection.writer.write(response)
        await connection.writer.drain()
        connection.bytes_out += len(response)
