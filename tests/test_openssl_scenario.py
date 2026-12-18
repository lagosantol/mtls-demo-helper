# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the documented services with an actual OpenSSL client."""

import os
import queue
import shutil
import socket
import subprocess
import threading
import time

import pytest

from mtls_demo_helper.app import DemoPlatform
from mtls_demo_helper.config.settings import ServiceSpec

OPENSSL = os.environ.get("OPENSSL_TEST_BINARY") or shutil.which("openssl")
pytestmark = pytest.mark.skipif(not OPENSSL, reason="OpenSSL executable is not available")


def wait_for(predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_openssl_echo_http_workflow(tmp_path):
    platform = DemoPlatform(tmp_path / "demo.yaml")
    platform.store.create_client_ca("lab", "ecdsa-secp256r1")
    key, csr, cert = (tmp_path / name for name in ("client.key", "client.csr", "client.crt"))
    subprocess.run(
        [OPENSSL, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)],
        check=True, capture_output=True,
    )
    subprocess.run(
        [OPENSSL, "req", "-new", "-key", str(key), "-out", str(csr), "-subj", "/CN=openssl-device"],
        check=True, capture_output=True,
    )
    cert.write_bytes(platform.store.issue_client_certificate("lab", csr_pem=csr.read_bytes()))
    echo_name = "echo-ecdsa-secp256r1"

    def client(port):
        ca = platform.store.data_dir / "server-ca" / "ecdsa-secp256r1" / "ca.crt"
        args = [
            OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
            "-verify_hostname", "localhost", "-verify_return_error", "-CAfile", str(ca),
            "-cert", str(cert), "-key", str(key), "-quiet",
        ]
        args.append("-ign_eof")
        return subprocess.Popen(
            args,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )

    try:
        platform.settings.services.clear()
        echo_port = free_port()
        platform.add_service(ServiceSpec(name=echo_name, type="tcp-echo", port=echo_port, profile="ecdsa-secp256r1"))
        http_port = free_port()
        platform.add_service(
            ServiceSpec(name="http", type="http", port=http_port, profile="ecdsa-secp256r1")
        )
        echo_contents = b"hello from openssl\n"
        http_request = (
            b"GET /index.html?device=openssl HTTP/1.1\r\nHost: localhost\r\n"
            b"X-Demo: openssl\r\nConnection: close\r\n\r\n"
        )
        for name, port, request in (
            (echo_name, echo_port, echo_contents),
            ("http", http_port, http_request),
        ):
            process = client(port)
            try:
                if name == echo_name:
                    output = queue.Queue()
                    thread = threading.Thread(target=lambda: output.put(process.stdout.read(len(request))), daemon=True)
                    thread.start()
                    process.stdin.write(request)
                    process.stdin.flush()
                    response = output.get(timeout=15)
                    errors = b""
                else:
                    response, errors = process.communicate(request, timeout=15)
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=10)
            if name == echo_name:
                assert response == echo_contents, errors
                runtime = platform.manager.runtime(echo_name)
                assert wait_for(lambda: any("hello from openssl" in e["message"] for e in runtime.logs))
            else:
                assert b"200 OK" in response, errors
                assert b"device" in response and b"openssl" in response
                assert b"X-Demo" in response and b"openssl" in response
    finally:
        platform.shutdown()
