# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
import http.client
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path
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
    status, page, _ = browser.request("GET", "/login")
    assert status == 200
    assert '<input name="username" autocomplete="username" autofocus>' in page
    assert '<input name="password" type="password" autocomplete="current-password">' in page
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


def test_console_authenticates_configured_unicode_password(platform):
    platform.settings.console.password = "démonstration 🔑"
    browser = Browser(platform)
    assert browser.login("wrong")[0] == 200
    assert browser.login("démonstration 🔑")[0] == 303
    assert browser.request("GET", "/")[0] == 200


@pytest.mark.parametrize(
    "path,title",
    [("/", "Dashboard"), ("/ca/server", "Server Certificates"),
     ("/ca/client", "Trusted Client CAs"), ("/client-certificates", "Client Certificates"),
     ("/api-keys", "API keys"), ("/services", "Services")],
)
def test_console_flat_navigation(platform, path, title):
    browser = Browser(platform)
    browser.login(platform.test_password)
    status, page, _ = browser.request("GET", path)
    assert status == 200
    nav = page.split("<nav>", 1)[1].split("</nav>", 1)[0]
    assert "<h3>" not in nav
    links = re.findall(r'<a href="([^"]+)"([^>]*)>([^<]+)</a>', nav)
    assert [(href, label) for href, _, label in links] == [
        ("/", "Dashboard"), ("/ca/server", "Server Certificates"),
        ("/ca/client", "Trusted Client CAs"), ("/client-certificates", "Client Certificates"),
        ("/api-keys", "API keys"), ("/services", "Services"),
    ]
    active = [(href, attrs) for href, attrs, _ in links if re.search(r'\baria-current=(?:"page"|page)', attrs)]
    assert len(active) == 1 and active[0][0] == path
    assert re.search(r'\bclass=(?:"on"|on)', active[0][1])
    assert f"<h1>{title}</h1>" in page
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in page
    assert '<a class="skip" href="#main">Skip to content</a>' in page
    assert "@media(max-width:760px)" in page


def test_console_dashboard_stat_cards_and_empty_events(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    status, page, _ = browser.request("GET", "/")

    assert status == 200
    assert '<section class="stats" aria-label="Overview">' in page
    for label in ("Running services", "Connected clients", "Trusted client CAs", "Server Certificates"):
        assert f'<span class="stat-label">{label}</span>' in page
    assert "<h2>Recent events</h2><p>No recent events.</p>" in page


def test_dashboard_service_start_stop_and_errors(platform, monkeypatch):
    browser = Browser(platform)
    browser.login(platform.test_password)
    csrf = browser.csrf()
    port = free_port()
    status, _, _ = browser.request(
        "POST", "/services/create",
        {"csrf": csrf, "name": "dashboard-echo", "type": "tcp-echo", "port": str(port),
         "profile": "ecdsa-secp256r1"},
    )
    assert status == 303
    status, page, _ = browser.request("GET", "/")
    assert status == 200
    assert 'action="/services/dashboard-echo/stop"' in page
    assert 'aria-label="Stop dashboard-echo"' in page
    assert 'action="/services/dashboard-echo/start"' not in page
    form = {"csrf": "invalid", "return_to": "dashboard"}
    assert browser.request("POST", "/services/dashboard-echo/stop", form)[0] == 403
    assert platform.manager.runtime("dashboard-echo").snapshot()["status"] == "running"

    form["csrf"] = csrf
    status, _, location = browser.request("POST", "/services/dashboard-echo/stop", form)
    assert status == 303 and location.startswith("/?msg=")
    assert platform.manager.runtime("dashboard-echo").snapshot()["status"] == "stopped"
    assert not platform.spec("dashboard-echo").enabled
    _, page, _ = browser.request("GET", location)
    assert "Service stopped" in page
    assert 'action="/services/dashboard-echo/start"' in page
    assert 'aria-label="Start dashboard-echo"' in page

    def fail_start(name):
        raise RuntimeError("Cannot start test service")

    with monkeypatch.context() as patch:
        patch.setattr(platform, "start_service", fail_start)
        status, _, location = browser.request("POST", "/services/dashboard-echo/start", form)
    assert status == 303 and location.startswith("/?err=")
    assert "Cannot start test service" in browser.request("GET", location)[1]
    status, _, location = browser.request("POST", "/services/dashboard-echo/start", form)
    assert status == 303 and location.startswith("/?msg=")
    assert platform.manager.runtime("dashboard-echo").snapshot()["status"] == "running"
    assert platform.spec("dashboard-echo").enabled


def test_console_client_ca_labels(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    status, page, _ = browser.request("GET", "/ca/client")
    assert status == 200
    for heading in ("Local Client CAs for tests", "Trusted Client CAs"):
        assert f"<h2>{heading}</h2>" in page
    for legend in ("Create a Client CA for tests", "Issue a test client certificate",
                   "Upload a new Trusted Client CA certificate"):
        assert f"<legend>{legend}</legend>" in page


def test_console_dashboard_lists_recent_runtime_events_escaped_and_newest_first(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    status, _, _ = browser.request(
        "POST", "/services/create",
        {"csrf": browser.csrf(), "name": "events", "type": "tcp-echo", "port": str(free_port()),
         "profile": "ecdsa-secp256r1", "tls_version": "1.3"},
    )
    assert status == 303

    runtime = platform.manager.runtime("events")
    runtime.apply({"event": "attempt", "time": "2026-01-01T00:00:00Z",
                   "peer": "older <script>alert(1)</script>"})
    runtime.apply({"event": "denied", "time": "2026-01-02T00:00:00Z",
                   "peer": "middle & peer"})
    runtime.apply({"event": "connect", "time": "2026-01-03T00:00:00Z",
                   "id": 1, "peer": "newest-peer", "common_name": "newest <b>client</b>"})

    status, page, _ = browser.request("GET", "/")
    assert status == 200
    recent = page.split("<h2>Recent events</h2>", 1)[1]
    newest = recent.index("2026-01-03T00:00:00Z")
    middle = recent.index("2026-01-02T00:00:00Z")
    oldest = recent.index("2026-01-01T00:00:00Z")
    assert newest < middle < oldest
    assert "newest &lt;b&gt;client&lt;/b&gt;" in recent
    assert "older &lt;script&gt;alert(1)&lt;/script&gt;" in recent
    assert "middle &amp; peer" in recent
    assert "<script>alert(1)</script>" not in recent


def test_console_destructive_forms_require_confirmation(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    platform.api_keys.create()
    platform.store.create_client_ca("confirm-lab", "ecdsa-secp256r1", trust=True)
    status, _, _ = browser.request(
        "POST", "/services/create",
        {"csrf": browser.csrf(), "name": "confirm-service", "type": "tcp-echo", "port": str(free_port()),
         "profile": "ecdsa-secp256r1", "tls_version": "1.3"},
    )
    assert status == 303

    _, api_page, _ = browser.request("GET", "/api-keys")
    _, client_ca_page, _ = browser.request("GET", "/ca/client")
    _, service_page, _ = browser.request("GET", "/services/confirm-service")
    assert re.search(r'<form[^>]*action="/api-keys/revoke"[^>]*data-confirm="[^"]+"', api_page)
    assert re.search(r'<form[^>]*action="/ca/client/untrust"[^>]*data-confirm="[^"]+"', client_ca_page)
    assert re.search(r'<form[^>]*action="/services/confirm-service/remove"[^>]*data-confirm="[^"]+"', service_page)


def test_console_api_key_field_is_masked_readonly_and_script_enhanced(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    _, token = platform.api_keys.create()

    conn = http.client.HTTPSConnection(
        "127.0.0.1", platform.settings.console.port, context=browser.context, timeout=30
    )
    conn.request("GET", "/api-keys", headers={"Cookie": browser.cookie})
    response = conn.getresponse()
    page = response.read().decode()
    csp = response.getheader("Content-Security-Policy")
    conn.close()

    assert response.status == 200
    assert f'<input type="password" value="{token}" readonly data-api-key aria-label="API key"' in page
    assert f"<noscript><details><summary>Show API key</summary><pre>{token}</pre></details></noscript>" in page
    static_page = re.sub(r"<script>.*?</script>", "", page, flags=re.DOTALL)
    assert not re.search(r"<button[^>]*>\s*Copy\s*</button>", static_page)
    script = re.search(r"<script>(.*?)</script>", page, re.DOTALL).group(1)
    assert "document.createElement('button')" in script
    assert "input.type = show ? 'text' : 'password'" in script
    assert "navigator.clipboard.writeText(input.value)" in script
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{digest}'" in csp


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


def test_console_issues_certificate_from_public_key(platform, caplog):
    from cryptography.hazmat.primitives import serialization
    from mtls_demo_helper.pki.keys import generate_key
    from mtls_demo_helper.profiles import get_profile

    browser = Browser(platform)
    caplog.set_level(logging.INFO)
    browser.login(platform.test_password)
    csrf = browser.csrf()
    browser.request("POST", "/ca/client/create", {"csrf": csrf, "name": "lab", "profile": "ecdsa-secp256r1"})
    public = generate_key(get_profile("ed25519")).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    status, page, _ = browser.request("POST", "/ca/client/issue", {"csrf": csrf, "ca": "lab", "public_key": public, "cn": ""})
    assert status == 303
    assert "Issued client certificate:" not in caplog.text
    assert "No client certificates issued yet." in browser.request("GET", "/client-certificates")[1]
    status, page, _ = browser.request("POST", "/ca/client/issue", {"csrf": csrf, "ca": "lab", "public_key": public, "cn": "sensor-7<script>"})
    assert status == 200 and "BEGIN CERTIFICATE" in page
    subject = r"CN=sensor-7\<script\>"
    assert f"Issued client certificate: CA='lab' subject={subject!r} serial=" in caplog.text
    assert public not in caplog.text
    page = browser.request("GET", "/client-certificates")[1]
    assert r"CN=sensor-7\&lt;script\&gt;" in page
    assert "CN=sensor-7<script>" not in page
    assert "<td>lab</td>" in page
    match = re.search(r'href="(/download/issued-client/\d+\.crt)"', page)
    assert match
    status, downloaded, _ = browser.request("GET", match.group(1))
    assert status == 200 and downloaded.startswith("-----BEGIN CERTIFICATE-----")
    platform.store = type(platform.store)(platform.store.data_dir)
    assert r"CN=sensor-7\&lt;script\&gt;" in browser.request("GET", "/client-certificates")[1]
    assert browser.request("GET", match.group(1))[1] == downloaded
    assert Browser(platform).request("GET", "/client-certificates")[0] == 303
    assert Browser(platform).request("GET", match.group(1))[0] == 303
    assert browser.request("GET", "/download/issued-client/99999.crt")[0] == 404
    assert "CN=sensor-7" not in browser.request("GET", "/ca/client")[1]


def test_client_certificates_search_and_pagination(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    with platform.store._issuance_database() as connection:
        connection.executemany(
            "INSERT INTO issuances (issued_at, ca_name, subject, serial, certificate) VALUES (?, ?, ?, ?, ?)",
            [(f"2026-01-{index + 1:02d}T12:00:00.000000+00:00", "lab", f"CN=sensor-{index:02d} & <x>",
              f"{index + 100:x}", b"certificate") for index in range(27)],
        )
    status, page, _ = browser.request("GET", "/client-certificates")
    assert status == 200 and "27 matching certificates" in page and "Page 1 of 2" in page
    assert "CN=sensor-26" in page and "CN=sensor-01" not in page
    assert 'href="/client-certificates?q=&amp;page=2">Next</a>' in page
    status, page, _ = browser.request("GET", "/client-certificates?page=2")
    assert status == 200 and "Page 2 of 2" in page
    assert "CN=sensor-00" in page and "CN=sensor-02" not in page
    assert 'href="/client-certificates?q=&amp;page=1">Previous</a>' in page
    search = urlencode({"q": "& <X>"})
    status, page, _ = browser.request("GET", "/client-certificates?" + search)
    assert status == 200 and "27 matching certificates" in page and 'value="&amp; &lt;X&gt;"' in page
    assert 'href="/client-certificates?q=%26+%3CX%3E&amp;page=2">Next</a>' in page
    status, page, _ = browser.request("GET", "/client-certificates?" + search + "&page=2")
    assert status == 200 and "Page 2 of 2" in page and "CN=sensor-00" in page
    status, page, _ = browser.request("GET", "/client-certificates?q=not-found")
    assert status == 200 and "0 matching certificates" in page and "No matching client certificates." in page
    assert browser.request("GET", "/client-certificates?page=999")[1].find("Page 2 of 2") >= 0
    for bad in ("0", "-1", "abc", "9" * 100):
        assert browser.request("GET", "/client-certificates?page=" + bad)[0] == 400
    assert browser.request("GET", "/client-certificates?q=" + "a" * 257)[0] == 400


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


@pytest.mark.parametrize("kind", ["tcp-echo"])
def test_console_creates_service(platform, kind):
    browser = Browser(platform)
    browser.login(platform.test_password)
    _, page, _ = browser.request("GET", "/services")
    assert re.search(rf'<option data-name-prefix="[^"]+">{kind}</option>', page)
    status, _, location = browser.request(
        "POST", "/services/create",
        {"csrf": browser.csrf(), "name": kind, "type": kind, "port": str(free_port()),
         "profile": "ecdsa-secp256r1", "tls_version": "1.2-1.3"},
    )
    assert status == 303 and "msg=" in location
    assert platform.manager.runtime(kind).status == "running"


def test_service_form_displays_editable_default_name(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    _, page, _ = browser.request("GET", "/services")
    assert 'data-service-create' in page
    assert '<input name="name" value="echo-rsa-2048"' in page
    assert "ML-DSA-87 requires 1.3" in page
    assert '<option data-name-prefix="echo">tcp-echo</option>' in page
    assert "mqtt" not in page.lower()
    assert '<option data-name-prefix="http">http</option>' in page


def test_service_form_updates_suggestions_without_overwriting_edits(platform, tmp_path):
    browser_binary = next(
        (path for path in (
            shutil.which("chromium"), shutil.which("chromium-browser"), shutil.which("google-chrome"),
            shutil.which("msedge"),
            str(Path(os.environ.get("PROGRAMFILES", "")) / "Google" / "Chrome" / "Application" / "chrome.exe"),
            str(Path(os.environ.get("PROGRAMFILES(X86)", "")) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
        ) if path and Path(path).is_file()),
        None,
    )
    if not browser_binary:
        pytest.skip("Chromium-based browser not available")
    browser = Browser(platform)
    browser.login(platform.test_password)
    _, page, _ = browser.request("GET", "/services")
    check = """
<script>
const form = document.querySelector('form[data-service-create]');
const nameInput = form.elements.name;
const values = [nameInput.value];
function select(field, value) {
  form.elements[field].value = value;
  form.elements[field].dispatchEvent(new Event('change', {bubbles: true}));
  values.push(nameInput.value);
}
select('profile', 'ecdsa-secp256r1');
select('profile', 'ml-dsa-87');
nameInput.value = 'custom-name';
nameInput.dispatchEvent(new Event('input', {bubbles: true}));
select('profile', 'rsa-4096');
nameInput.value = '';
nameInput.dispatchEvent(new Event('input', {bubbles: true}));
select('profile', 'ecdsa-secp384r1');
document.body.textContent = JSON.stringify(values);
</script>
"""
    page_path = tmp_path / "services.html"
    page_path.write_text(page.replace("</body>", check + "</body>"), encoding="utf-8")
    env = dict(os.environ, TEMP=str(tmp_path), TMP=str(tmp_path), TMPDIR=str(tmp_path))
    result = subprocess.run(
        [browser_binary, "--headless", "--disable-gpu", "--disable-background-networking", "--no-first-run",
         f"--user-data-dir={tmp_path / 'browser-profile'}", "--dump-dom", page_path.as_uri()],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, env=env, check=True,
    )
    assert (
        '["echo-rsa-2048","echo-ecdsa-secp256r1","echo-ml-dsa-87","custom-name",""]'
    ) in result.stdout


@pytest.mark.parametrize(
    ("profile", "submitted_name", "expected"),
    [
        ("ecdsa-secp256r1", "", "echo-ecdsa-secp256r1"),
        ("eddsa-ed25519", "   ", "echo-eddsa-ed25519"),
        ("ml-dsa-87", None, "echo-ml-dsa-87"),
        ("rsa-2048", "custom", "custom"),
    ],
)
def test_console_service_name_default(platform, profile, submitted_name, expected):
    browser = Browser(platform)
    browser.login(platform.test_password)
    form = {
        "csrf": browser.csrf(), "type": "tcp-echo", "profile": profile,
        "port": str(free_port()), "tls_version": "1.3",
    }
    if submitted_name is not None:
        form["name"] = submitted_name
    status, _, location = browser.request("POST", "/services/create", form)
    assert status == 303 and f"/services/{expected}?" in location and "msg=" in location
    assert platform.manager.runtime(expected).status == "running"
    assert DemoPlatform(platform.config_path).spec(expected).name == expected


def test_console_rejects_duplicate_generated_name(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    form = {
        "csrf": browser.csrf(), "name": "", "type": "tcp-echo", "profile": "ecdsa-secp256r1",
        "port": str(free_port()),
    }
    assert "msg=" in browser.request("POST", "/services/create", form)[2]
    form["port"] = str(free_port())
    status, _, location = browser.request("POST", "/services/create", form)
    assert status == 303 and "err=" in location
    assert len(platform.settings.services) == 1
    assert platform.manager.runtime("echo-ecdsa-secp256r1").status == "running"


@pytest.mark.parametrize("kind", ["tcp-in", "tcp-out"])
def test_console_rejects_removed_service_type(platform, kind):
    browser = Browser(platform)
    browser.login(platform.test_password)
    _, page, _ = browser.request("GET", "/services")
    assert f">{kind}</option>" not in page
    status, _, location = browser.request(
        "POST", "/services/create",
        {"csrf": browser.csrf(), "name": kind, "type": kind, "port": str(free_port()),
         "profile": "ecdsa-secp256r1"},
    )
    assert status == 303 and "err=" in location
    assert not platform.settings.services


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
