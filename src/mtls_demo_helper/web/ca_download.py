# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Unauthenticated HTTP endpoint publishing the server CA certificates.

Educational only: the CA is delivered over plain HTTP, so a reader must verify
its fingerprint through another channel. Never expose this in production.
"""

from __future__ import annotations

import html
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mtls_demo_helper.web import DemoHTTPServer
from mtls_demo_helper.pki.authority import fingerprint_sha256
from mtls_demo_helper.pki.store import PKIStore
from mtls_demo_helper.profiles import PROFILES, get_profile

LOGGER = logging.getLogger(__name__)


class CADownloadHandler(BaseHTTPRequestHandler):
    server_version = "mtls-demo-helper-ca"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    @property
    def store(self) -> PKIStore:
        return self.server.store  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, content_type: str, filename: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            rows = []
            for profile in PROFILES.values():
                fingerprint = fingerprint_sha256(self.store.server_ca(profile).certificate)
                rows.append(
                    f'<tr><td><a href="/ca/{profile.id}">{html.escape(profile.label)}</a></td>'
                    f"<td><code>{html.escape(fingerprint)}</code></td></tr>"
                )
            page = (
                "<!doctype html><meta charset=utf-8><title>Server CAs</title>"
                "<h1>Server CA certificates</h1>"
                "<p>Educational use only. Verify the fingerprint through another channel before trusting a CA.</p>"
                "<table border=1 cellpadding=4><tr><th>Profile</th><th>SHA-256 fingerprint</th></tr>"
                + "".join(rows) + "</table>"
            )
            self._send(200, page.encode(), "text/html; charset=utf-8")
            return
        if path.startswith("/ca/"):
            name = path[len("/ca/"):]
            for suffix in (".crt", ".pem"):
                if name.endswith(suffix):
                    name = name[: -len(suffix)]
            try:
                profile = get_profile(name)
            except ValueError:
                self._send(404, b"Unknown profile\n", "text/plain; charset=utf-8")
                return
            self._send(
                200, self.store.server_ca_pem(profile), "application/x-pem-file", f"server-ca-{profile.id}.crt"
            )
            return
        self._send(404, b"Not found\n", "text/plain; charset=utf-8")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        LOGGER.info("CA download %s - %s", self.address_string(), format % args)


def create_ca_download_server(bind: str, port: int, store: PKIStore) -> ThreadingHTTPServer:
    server = DemoHTTPServer((bind, port), CADownloadHandler)
    server.store = store  # type: ignore[attr-defined]
    return server
