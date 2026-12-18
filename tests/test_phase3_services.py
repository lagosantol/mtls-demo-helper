# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""HTTP service exercised through real worker processes and mTLS."""

import socket
import ssl

import pytest

from mtls_demo_helper.config.settings import ConfigError, ServiceSpec
from test_services import Device, free_port, platform, wait_for


PROFILE = "ecdsa-secp256r1"


def spec(kind, **kwargs):
    return ServiceSpec(name=kind, type=kind, port=free_port(), profile=PROFILE, **kwargs)


def connect(platform, service, device=None):
    ca = platform.store.data_dir / "server-ca" / PROFILE / "ca.crt"
    context = ssl.create_default_context(cafile=str(ca))
    if device:
        context.load_cert_chain(str(device.cert), str(device.key))
    raw = socket.create_connection(("127.0.0.1", service.port), timeout=5)
    try:
        client = context.wrap_socket(raw, server_hostname="localhost")
        client.settimeout(5)
        return client
    except Exception:
        raw.close()
        raise


def receive_all(client):
    chunks = []
    while chunk := client.recv(4096):
        chunks.append(chunk)
    return b"".join(chunks)


@pytest.mark.parametrize("kind", ["tcp-in", "tcp-out"])
def test_removed_services_report_configuration_migration(kind):
    with pytest.raises(ConfigError, match="was removed"):
        spec(kind)


@pytest.mark.parametrize("kind", ["http"])
def test_services_without_options_reject_them(kind):
    with pytest.raises(ConfigError, match="does not accept options"):
        spec(kind, options={"unexpected": True})


@pytest.mark.parametrize("version", ["1.0", "1.1"])
def test_http_request_display_escaped(platform, tmp_path, version):
    service = spec("http")
    platform.add_service(service)
    device = Device(platform, tmp_path, "lab", PROFILE, "web-device")
    request = (f"GET /index.html?tag=%3Cscript%3E&tag=two&empty= HTTP/{version}\r\n"
               "Host: localhost\r\nX-Test: <value>\r\n\r\n").encode()
    with connect(platform, service, device) as client:
        client.sendall(request)
        response = receive_all(client)
    headers, body = response.split(b"\r\n\r\n", 1)
    assert headers.startswith(b"HTTP/1.1 200 OK\r\n")
    assert f"Content-Length: {len(body)}".encode() in headers
    assert f"HTTP/{version}".encode() in body
    assert b"X-Test: &lt;value&gt;" in body
    assert b"tag = &lt;script&gt;" in body and b"tag = two" in body and b"empty = " in body
    runtime = platform.manager.runtime(service.name)
    assert wait_for(lambda: any(e["event"] == "disconnect" for e in runtime.events))
    messages = [entry["message"] for entry in runtime.logs]
    assert any("X-Test: <value>" in message for message in messages)
    assert any("tag = <script>" in message for message in messages)
    event = next(e for e in runtime.events if e["event"] == "disconnect")
    assert event["bytes_in"] == len(request) and event["bytes_out"] == len(response)


@pytest.mark.parametrize("payload,status", [
    (b"POST /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n", b"405 Method Not Allowed"),
    (b"GET /other HTTP/1.1\r\n\r\n", b"404 Not Found"),
    (b"GET /index.html HTTP/2.0\r\n\r\n", b"400 Bad Request"),
    (b"GET http://example.com/index.html HTTP/1.1\r\n\r\n", b"400 Bad Request"),
    (b"GET /index.html# HTTP/1.1\r\n\r\n", b"400 Bad Request"),
    (b"GET /index.html HTTP/1.1\r\nBad Header: x\r\n\r\n", b"400 Bad Request"),
    (b"GET /index.html HTTP/1.1\r\nX: " + b"a" * 16384 + b"\r\n\r\n", b"400 Bad Request"),
])
def test_http_rejects_unsupported_and_invalid_requests(platform, tmp_path, payload, status):
    service = spec("http")
    platform.add_service(service)
    device = Device(platform, tmp_path, "lab", PROFILE, "web-device")
    with connect(platform, service, device) as client:
        client.sendall(payload)
        response = receive_all(client)
    assert response.startswith(b"HTTP/1.1 " + status)


@pytest.mark.parametrize("kind", ["tcp-echo", "http"])
def test_services_reject_unauthenticated_clients(platform, kind):
    service = spec(kind)
    platform.add_service(service)
    try:
        with connect(platform, service) as client:
            client.sendall(b"GET /index.html HTTP/1.1\r\n\r\n")
            try:
                data = client.recv(1024)
            except (OSError, ssl.SSLError):
                data = b""
            assert not data
    except (OSError, ssl.SSLError):
        pass
    runtime = platform.manager.runtime(service.name)
    assert wait_for(lambda: any(e["event"] == "denied" for e in runtime.events))
    assert not any(e["event"] == "connect" for e in runtime.events)


def test_http_rejects_untrusted_client(platform, tmp_path):
    service = spec("http")
    platform.add_service(service)
    platform.store.create_client_ca("other", PROFILE, trust=False)
    device = Device(platform, tmp_path, "other", PROFILE, "outsider")
    try:
        with connect(platform, service, device) as client:
            client.sendall(b"GET /index.html HTTP/1.1\r\n\r\n")
            try:
                data = client.recv(1024)
            except OSError:
                data = b""
            assert not data
    except OSError:
        pass
    runtime = platform.manager.runtime(service.name)
    assert wait_for(lambda: any(e["event"] == "denied" for e in runtime.events))
    assert not any(e["event"] == "connect" for e in runtime.events)
