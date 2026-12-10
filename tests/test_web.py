# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
import http.client
import re
import socket
import ssl
import time
from urllib.parse import urlencode

import pytest

from mtls_demo_helper.app import DemoPlatform
from mtls_demo_helper.profiles import PROFILES


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture
def platform(tmp_path):
    instance = DemoPlatform(tmp_path / "demo.yaml")
    instance.settings.services.clear()
    instance.settings.console.port = free_port()
    instance.settings.ca_download.port = free_port()
    password = instance.generated_password
    instance.start_web()
    instance.test_password = password
    yield instance
    instance.shutdown()


class Browser:
    def __init__(self, platform: DemoPlatform) -> None:
        self.platform = platform
        ca = platform.store.data_dir / "server-ca" / platform.settings.console.profile / "ca.crt"
        self.context = ssl.create_default_context(cafile=str(ca))
        self.cookie = ""

    def request(self, method, path, form=None):
        conn = http.client.HTTPSConnection("127.0.0.1", self.platform.settings.console.port, context=self.context, timeout=30)
        headers = {"Cookie": self.cookie} if self.cookie else {}
        body = None
        if form is not None:
            body = urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read().decode()
        set_cookie = response.getheader("Set-Cookie")
        if set_cookie:
            self.cookie = set_cookie.split(";", 1)[0]
        result = (response.status, data, response.getheader("Location"))
        conn.close()
        return result

    def login(self, password):
        return self.request("POST", "/login", {"username": "admin", "password": password})

    def csrf(self):
        _, page, _ = self.request("GET", "/")
        return re.search(r'name="csrf" value="([^"]+)"', page).group(1)


def wait_for(predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_ca_download_serves_each_profile(platform):
    port = platform.settings.ca_download.port
    for profile in PROFILES:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", f"/ca/{profile}")
        response = conn.getresponse()
        assert response.status == 200
        assert response.read() == platform.store.server_ca_pem(profile)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/ca/ed25519.crt")
    assert conn.getresponse().status == 200
    for bad in ("/ca/unknown", "/ca/../../etc/passwd", "/other"):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", bad)
        assert conn.getresponse().status == 404
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/")
    page = conn.getresponse().read().decode()
    assert "ml-dsa-87" in page


def test_console_requires_login(platform):
    browser = Browser(platform)
    status, _, location = browser.request("GET", "/")
    assert (status, location) == (303, "/login")
    status, _, location = browser.request("GET", "/services")
    assert (status, location) == (303, "/login")
    status, page, _ = browser.login("wrong")
    assert status == 200 and "Invalid user or password" in page
    assert browser.cookie == ""
    status, _, location = browser.login(platform.test_password)
    assert (status, location) == (303, "/")
    status, page, _ = browser.request("GET", "/")
    assert status == 200 and "Dashboard" in page


def test_console_rejects_missing_csrf_and_logs_out(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    status, _, _ = browser.request("POST", "/ca/client/create", {"name": "x", "profile": "rsa-2048"})
    assert status == 403
    assert platform.store.list_client_cas() == []
    csrf = browser.csrf()
    browser.request("POST", "/logout", {"csrf": csrf})
    assert browser.request("GET", "/")[0] == 303


def test_console_manages_cas(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    csrf = browser.csrf()
    status, _, location = browser.request("POST", "/ca/client/create", {"csrf": csrf, "name": "lab", "profile": "ml-dsa-87", "trust": "1"})
    assert status == 303 and "msg=" in location
    assert platform.store.list_client_cas() == ["lab"]
    assert [p.stem for p in platform.store.trusted_certificates()] == ["lab"]
    _, page, _ = browser.request("GET", "/ca/client")
    assert "ML-DSA-87" in page and "lab" in page
    status, page, _ = browser.request("GET", "/download/client/lab.crt")
    assert status == 200 and page.startswith("-----BEGIN CERTIFICATE-----")
    status, page, _ = browser.request("GET", "/download/server/rsa-2048.crt")
    assert status == 200 and page.startswith("-----BEGIN CERTIFICATE-----")
    status, _, location = browser.request("POST", "/ca/client/untrust", {"csrf": csrf, "name": "lab"})
    assert status == 303 and platform.store.trusted_certificates() == []
    _, _, location = browser.request("POST", "/ca/client/create", {"csrf": csrf, "name": "../bad", "profile": "rsa-2048"})
    assert "err=" in location


def test_console_issues_certificate_from_public_key(platform):
    from cryptography.hazmat.primitives import serialization
    from mtls_demo_helper.pki.keys import generate_key
    from mtls_demo_helper.profiles import get_profile

    browser = Browser(platform)
    browser.login(platform.test_password)
    csrf = browser.csrf()
    browser.request("POST", "/ca/client/create", {"csrf": csrf, "name": "lab", "profile": "ecdsa-secp256r1"})
    public = generate_key(get_profile("ed25519")).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    status, page, _ = browser.request("POST", "/ca/client/issue", {"csrf": csrf, "ca": "lab", "public_key": public, "cn": ""})
    assert status == 303
    status, page, _ = browser.request("POST", "/ca/client/issue", {"csrf": csrf, "ca": "lab", "public_key": public, "cn": "sensor-7"})
    assert status == 200 and "BEGIN CERTIFICATE" in page


def test_console_runs_a_service_lifecycle(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    csrf = browser.csrf()
    port = free_port()
    status, _, location = browser.request(
        "POST", "/services/create",
        {"csrf": csrf, "name": "echo", "type": "tcp-echo", "port": str(port), "profile": "ecdsa-secp256r1", "tls_version": "1.3"},
    )
    assert status == 303 and "msg=" in location
    assert platform.manager.runtime("echo").status == "running"
    _, page, _ = browser.request("GET", "/services/echo")
    assert "running" in page and "Instance log" in page
    _, _, location = browser.request(
        "POST", "/services/create",
        {"csrf": csrf, "name": "again", "type": "tcp-echo", "port": str(port), "profile": "rsa-2048", "tls_version": "1.3"},
    )
    assert "err=" in location and not any(s.name == "again" for s in platform.settings.services)
    status, _, _ = browser.request("POST", "/services/echo/stop", {"csrf": csrf})
    assert status == 303 and platform.manager.runtime("echo").status == "stopped"
    browser.request("POST", "/services/echo/start", {"csrf": csrf})
    assert platform.manager.runtime("echo").status == "running"
    browser.request("POST", "/services/echo/remove", {"csrf": csrf})
    assert platform.settings.services == []
    assert browser.request("GET", "/services/echo")[0] == 404


def test_console_requires_tls(platform):
    with pytest.raises((ssl.SSLError, OSError, http.client.HTTPException)):
        conn = http.client.HTTPConnection("127.0.0.1", platform.settings.console.port, timeout=5)
        conn.request("GET", "/")
        conn.getresponse().read()


def test_port_conflict_message_names_the_port(platform):
    import pytest as _pytest
    other = DemoPlatform(platform.config_path)
    other.settings.ca_download.port = platform.settings.ca_download.port
    with _pytest.raises(OSError, match=str(platform.settings.ca_download.port)):
        other.start_web()
