# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""HTTPS administration console (TLS, password login; no client certificate).

Pages are rendered on the server; every state-changing request is a POST that
carries the session's CSRF token.
"""

from __future__ import annotations

import hmac
import html
import logging
import re
import secrets
import time
from http import cookies
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, quote, unquote

from cryptography import x509

from mtls_demo_helper.config.passwords import verify_password
from mtls_demo_helper.config.settings import SERVICE_TYPES, ServiceSpec
from mtls_demo_helper.pki.authority import certificate_pem, fingerprint_sha256
from mtls_demo_helper.profiles import PROFILES, get_profile
from mtls_demo_helper.tls import create_tls_only_server_context
from mtls_demo_helper.web import DemoHTTPServer

if TYPE_CHECKING:
    from mtls_demo_helper.app import DemoPlatform

LOGGER = logging.getLogger(__name__)
MAX_BODY = 256 * 1024
SESSION_SECONDS = 8 * 3600
COOKIE = "mtls_demo_session"
STYLE = (
    "body{font-family:system-ui,sans-serif;margin:0;display:flex;min-height:100vh}"
    "nav{background:#1f2937;color:#fff;padding:1rem;min-width:13rem}"
    "nav a{display:block;color:#d1d5db;padding:.3rem 0;text-decoration:none}"
    "nav a.on{color:#fff;font-weight:bold}nav h3{margin:.8rem 0 .2rem;font-size:.8rem;color:#9ca3af}"
    "main{padding:1.5rem;flex:1;overflow:auto}table{border-collapse:collapse;margin:.5rem 0}"
    "td,th{border:1px solid #d1d5db;padding:.3rem .6rem;text-align:left;vertical-align:top}"
    "th{background:#f3f4f6}pre{background:#f3f4f6;padding:.6rem;overflow:auto;max-height:24rem}"
    "textarea{width:40rem;max-width:100%;height:9rem;font-family:monospace}"
    "fieldset{margin:1rem 0;max-width:46rem}label{display:block;margin:.4rem 0}"
    ".ok{color:#047857}.ko{color:#b91c1c}.warn{background:#fef3c7;padding:.5rem}"
    ".err{background:#fee2e2;padding:.5rem}.msg{background:#d1fae5;padding:.5rem}"
    "button{margin:.2rem 0}form.inline{display:inline}"
)


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


class Session:
    def __init__(self) -> None:
        self.csrf = secrets.token_urlsafe(24)
        self.expires = time.monotonic() + SESSION_SECONDS


class ConsoleHandler(BaseHTTPRequestHandler):
    server_version = "mtls-demo-helper-console"
    sys_version = ""
    protocol_version = "HTTP/1.0"
    timeout = 30

    @property
    def platform(self) -> "DemoPlatform":
        return self.server.platform  # type: ignore[attr-defined]

    @property
    def sessions(self) -> dict[str, Session]:
        return self.server.sessions  # type: ignore[attr-defined]

    # Plumbing

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        LOGGER.debug("console %s - %s", self.address_string(), format % args)

    def _session(self) -> tuple[str, Session] | None:
        header = self.headers.get("Cookie")
        if not header:
            return None
        try:
            jar = cookies.SimpleCookie(header)
        except cookies.CookieError:
            return None
        morsel = jar.get(COOKIE)
        if morsel is None:
            return None
        session = self.sessions.get(morsel.value)
        if session is None or session.expires < time.monotonic():
            self.sessions.pop(morsel.value, None)
            return None
        return morsel.value, session

    def _send(self, status: int, body: bytes, content_type: str = "text/html; charset=utf-8",
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header(
            "Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'"
        )
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location: str, headers: dict[str, str] | None = None) -> None:
        self._send(303, b"", headers={"Location": location, **(headers or {})})

    def _form(self) -> dict[str, str]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise HttpError(400, "Invalid Content-Length") from None
        if length < 0 or length > MAX_BODY:
            raise HttpError(413, "Request too large")
        data = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        return {key: values[0] for key, values in data.items()}

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        try:
            if method == "GET" and path == "/login":
                return self._login_page()
            if method == "POST" and path == "/login":
                return self._login()
            current = self._session()
            if current is None:
                return self._redirect("/login")
            token, session = current
            if method == "POST":
                form = self._form()
                if not hmac.compare_digest(form.get("csrf", ""), session.csrf):
                    raise HttpError(403, "Invalid CSRF token")
                if path == "/logout":
                    self.sessions.pop(token, None)
                    return self._redirect("/login", {"Set-Cookie": f"{COOKIE}=; Max-Age=0; Path=/; Secure; HttpOnly"})
                return self._post(path, form, session)
            return self._get(path, session)
        except HttpError as exc:
            self._send(exc.status, self._page("Error", f'<p class="err">{esc(exc.message)}</p>', None, ""), )
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            LOGGER.exception("Console error on %s %s", method, path)
            self._send(500, self._page("Error", '<p class="err">Internal error; see the console log.</p>', None, ""))

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    # Layout

    def _page(self, title: str, body: str, session: Session | None, active: str, refresh: int = 0) -> bytes:
        meta = f'<meta http-equiv="refresh" content="{refresh}">' if refresh else ""
        nav = ""
        if session is not None:
            def link(href: str, label: str) -> str:
                return f'<a href="{href}"{" class=on" if href == active else ""}>{esc(label)}</a>'
            nav = (
                "<nav><b>mtls-demo-helper</b>" + link("/", "Dashboard")
                + "<h3>CERTIFICATE AUTHORITIES</h3>" + link("/ca/server", "Server CA") + link("/ca/client", "Client CA")
                + "<h3>SERVICES</h3>" + link("/services", "Services")
                + f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(session.csrf)}">'
                "<button>Log out</button></form></nav>"
            )
        return (
            f"<!doctype html><html><head><meta charset=utf-8>{meta}<title>{esc(title)}</title>"
            f"<style>{STYLE}</style></head><body>{nav}<main><h1>{esc(title)}</h1>{body}</main></body></html>"
        ).encode()

    @staticmethod
    def _csrf(session: Session) -> str:
        return f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'

    def _notice(self) -> str:
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        data = parse_qs(query)
        out = ""
        if "msg" in data:
            out += f'<p class="msg">{esc(data["msg"][0])}</p>'
        if "err" in data:
            out += f'<p class="err">{esc(data["err"][0])}</p>'
        return out

    def _back(self, path: str, *, msg: str = "", err: str = "") -> None:
        key, text = ("err", err) if err else ("msg", msg)
        self._redirect(f"{path}?{key}={quote(text)}" if text else path)

    # Login

    def _login_page(self, error: str = "") -> None:
        body = (
            (f'<p class="err">{esc(error)}</p>' if error else "")
            + '<form method="post" action="/login"><label>User <input name="username" autofocus></label>'
            '<label>Password <input name="password" type="password"></label><button>Log in</button></form>'
        )
        self._send(200, self._page("Log in", body, None, ""))

    def _login(self) -> None:
        form = self._form()
        console = self.platform.settings.console
        ok = hmac.compare_digest(form.get("username", ""), console.username)
        ok = verify_password(form.get("password", ""), console.password_hash) and ok
        if not ok:
            time.sleep(1)
            LOGGER.warning("Failed console login from %s", self.address_string())
            return self._login_page("Invalid user or password")
        token = secrets.token_urlsafe(32)
        self.sessions[token] = Session()
        self._redirect("/", {"Set-Cookie": f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict"})

    # GET pages

    def _get(self, path: str, session: Session) -> None:
        if path == "/":
            return self._dashboard(session)
        if path == "/ca/server":
            return self._server_ca(session)
        if path == "/ca/client":
            return self._client_ca(session)
        if path == "/services":
            return self._services(session)
        if (match := re.fullmatch(r"/services/([^/]+)", path)):
            return self._service(unquote(match.group(1)), session)
        if (match := re.fullmatch(r"/download/server/([^/]+)\.crt", path)):
            profile = get_profile(unquote(match.group(1)))
            return self._download(self.platform.store.server_ca_pem(profile), f"server-ca-{profile.id}.crt")
        if (match := re.fullmatch(r"/download/client/([^/]+)\.crt", path)):
            try:
                pem = (self.platform.store.client_ca(unquote(match.group(1)))).certificate
            except (KeyError, ValueError):
                raise HttpError(404, "Unknown client CA") from None
            return self._download(certificate_pem(pem), f"client-ca-{unquote(match.group(1))}.crt")
        raise HttpError(404, "Not found")

    def _download(self, pem: bytes, filename: str) -> None:
        self._send(200, pem, "application/x-pem-file", {"Content-Disposition": f'attachment; filename="{filename}"'})

    def _status_cell(self, snapshot: dict) -> str:
        css = {"running": "ok", "failed": "ko"}.get(snapshot["status"], "")
        return f'<span class="{css}">{esc(snapshot["status"])}</span>'

    def _dashboard(self, session: Session) -> None:
        platform = self.platform
        rows = []
        runtimes = {r.spec.name: r for r in platform.manager.runtimes()}
        for spec in platform.settings.services:
            runtime = runtimes.get(spec.name)
            snap = runtime.snapshot() if runtime else {"status": "stopped", "clients": [], "error": None}
            rows.append(
                f'<tr><td><a href="/services/{quote(spec.name)}">{esc(spec.name)}</a></td><td>{esc(spec.type)}</td>'
                f"<td>{spec.port}</td><td>{esc(get_profile(spec.profile).label)}</td><td>TLS {esc(spec.tls_version)}</td>"
                f"<td>{self._status_cell(snap)}</td><td>{len(snap['clients'])}</td></tr>"
            )
        ca = platform.settings.ca_download
        body = (
            self._notice()
            + "<table><tr><th>Name</th><th>Type</th><th>Port</th><th>Profile</th><th>TLS</th><th>Status</th><th>Clients</th></tr>"
            + "".join(rows) + "</table>"
            + (f"<p>No service defined. <a href=\"/services\">Create one</a>.</p>" if not rows else "")
            + f"<p>Server CA download (HTTP, educational only): port {ca.port}, <code>GET /ca/&lt;profile&gt;</code></p>"
            + f"<p>Trusted client CAs: {len(platform.store.trusted_certificates())}</p>"
        )
        self._send(200, self._page("Dashboard", body, session, "/", refresh=5))

    def _server_ca(self, session: Session) -> None:
        platform = self.platform
        port = platform.settings.ca_download.port
        rows = []
        for profile in PROFILES.values():
            authority = platform.store.server_ca(profile)
            rows.append(
                f"<tr><td>{esc(profile.label)}</td><td>{esc(authority.common_name)}</td>"
                f"<td><code>{esc(fingerprint_sha256(authority.certificate))}</code></td>"
                f"<td>{esc(authority.certificate.not_valid_after_utc.date())}</td>"
                f'<td><a href="/download/server/{profile.id}.crt">download</a> · '
                f"<code>GET http://&lt;host&gt;:{port}/ca/{profile.id}</code></td></tr>"
            )
        body = (
            "<p>Each profile has its own server CA, which signs the server certificate used by services of that profile. "
            f"Console profile: {esc(get_profile(platform.settings.console.profile).label)}.</p>"
            "<table><tr><th>Profile</th><th>CA</th><th>SHA-256 fingerprint</th><th>Expires</th><th>Download</th></tr>"
            + "".join(rows) + "</table>"
            f"<p>Server names in certificates: <code>{esc(', '.join(platform.settings.server_names))}</code> "
            "(edit <code>server_names</code> in the YAML file and restart the services).</p>"
        )
        self._send(200, self._page("Server CA", self._notice() + body, session, "/ca/server"))

    def _client_ca(self, session: Session) -> None:
        store = self.platform.store
        csrf = self._csrf(session)
        trusted = {p.stem for p in store.trusted_certificates()}
        rows = []
        for name in store.list_client_cas():
            authority = store.client_ca(name)
            rows.append(
                f"<tr><td>{esc(name)}</td><td>{esc(authority.profile.label)}</td>"
                f"<td><code>{esc(fingerprint_sha256(authority.certificate))}</code></td>"
                f"<td>{'trusted' if name in trusted else 'not trusted'}</td>"
                f'<td><a href="/download/client/{quote(name)}.crt">download</a></td></tr>'
            )
        trusted_rows = []
        for path in store.trusted_certificates():
            certificate = x509.load_pem_x509_certificate(path.read_bytes())
            trusted_rows.append(
                f"<tr><td>{esc(path.stem)}</td><td>{esc(certificate.subject.rfc4514_string())}</td>"
                f"<td><code>{esc(fingerprint_sha256(certificate))}</code></td>"
                f'<td><form class="inline" method="post" action="/ca/client/untrust">{csrf}'
                f'<input type="hidden" name="name" value="{esc(path.stem)}"><button>Remove</button></form></td></tr>'
            )
        profiles = "".join(f'<option value="{p.id}">{esc(p.label)}</option>' for p in PROFILES.values())
        cas = "".join(f"<option>{esc(n)}</option>" for n in store.list_client_cas())
        body = (
            "<h2>Client CAs managed here</h2>"
            "<table><tr><th>Name</th><th>Profile</th><th>SHA-256 fingerprint</th><th>Trust</th><th>Certificate</th></tr>"
            + "".join(rows) + "</table>"
            f'<fieldset><legend>Create a client CA (with its private key)</legend>'
            f'<form method="post" action="/ca/client/create">{csrf}'
            '<label>Name <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"></label>'
            f"<label>Profile <select name=profile>{profiles}</select></label>"
            '<label><input type="checkbox" name="trust" value="1" checked> Trust this CA for all mTLS services</label>'
            "<button>Create</button></form></fieldset>"
            f'<fieldset><legend>Issue a client certificate</legend>'
            f'<form method="post" action="/ca/client/issue">{csrf}'
            f"<label>CA <select name=ca>{cas}</select></label>"
            "<label>CSR (PEM; proves possession of the key)<br><textarea name=csr></textarea></label>"
            "<p>or</p>"
            "<label>Public key (PEM)<br><textarea name=public_key></textarea></label>"
            "<label>Common name (required with a public key) <input name=cn></label>"
            '<p class="warn">A bare public key does not prove that the requester holds the private key.</p>'
            "<button>Issue</button></form></fieldset>"
            "<h2>Trusted client CAs (global list)</h2>"
            "<p>Clients presenting a certificate signed by one of these CAs are accepted by every mTLS service.</p>"
            "<table><tr><th>Name</th><th>Subject</th><th>SHA-256 fingerprint</th><th></th></tr>"
            + "".join(trusted_rows) + "</table>"
            f'<fieldset><legend>Trust an uploaded CA certificate</legend>'
            f'<form method="post" action="/ca/client/trust">{csrf}'
            '<label>Name <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"></label>'
            "<label>CA certificate (PEM)<br><textarea name=pem required></textarea></label>"
            "<button>Trust</button></form></fieldset>"
        )
        self._send(200, self._page("Client CA", self._notice() + body, session, "/ca/client"))

    def _services(self, session: Session) -> None:
        platform = self.platform
        runtimes = {r.spec.name: r for r in platform.manager.runtimes()}
        rows = []
        for spec in platform.settings.services:
            runtime = runtimes.get(spec.name)
            snap = runtime.snapshot() if runtime else {"status": "stopped", "clients": []}
            rows.append(
                f'<tr><td><a href="/services/{quote(spec.name)}">{esc(spec.name)}</a></td><td>{esc(spec.type)}</td>'
                f"<td>{spec.port}</td><td>{esc(get_profile(spec.profile).label)}</td><td>TLS {esc(spec.tls_version)}</td>"
                f"<td>{self._status_cell(snap)}</td></tr>"
            )
        types = "".join(f"<option>{esc(t)}</option>" for t in SERVICE_TYPES)
        profiles = "".join(f'<option value="{p.id}">{esc(p.label)}</option>' for p in PROFILES.values())
        body = (
            "<table><tr><th>Name</th><th>Type</th><th>Port</th><th>Profile</th><th>TLS</th><th>Status</th></tr>"
            + "".join(rows) + "</table>"
            f'<fieldset><legend>New service instance</legend><form method="post" action="/services/create">{self._csrf(session)}'
            '<label>Name <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"></label>'
            f"<label>Type <select name=type>{types}</select></label>"
            '<label>Port <input name="port" type="number" min="1" max="65535" required></label>'
            f"<label>Profile (one per port) <select name=profile>{profiles}</select></label>"
            '<label>TLS version <select name=tls_version><option value="">default (1.2 and 1.3; ML-DSA: 1.3)</option><option>1.3</option><option>1.2</option><option>1.2-1.3</option></select>'
            " (ML-DSA-87 requires 1.3)</label><button>Create and start</button></form></fieldset>"
        )
        self._send(200, self._page("Services", self._notice() + body, session, "/services", refresh=0))

    def _service(self, name: str, session: Session) -> None:
        platform = self.platform
        try:
            spec = platform.spec(name)
        except KeyError:
            raise HttpError(404, "Unknown service") from None
        try:
            runtime = platform.manager.runtime(name)
            snap = runtime.snapshot()
            logs, events = list(runtime.logs), list(runtime.events)
        except KeyError:
            snap = {"status": "stopped", "clients": [], "error": None}
            logs, events = [], []
        csrf = self._csrf(session)
        base = f"/services/{quote(name)}"
        running = snap["status"] in ("starting", "running")
        action = (
            f'<form class="inline" method="post" action="{base}/stop">{csrf}<button>Stop</button></form>'
            if running else
            f'<form class="inline" method="post" action="{base}/start">{csrf}<button>Start</button></form>'
        )
        action += (
            f' <form class="inline" method="post" action="{base}/remove">{csrf}<button>Delete</button></form>'
        )
        clients = "".join(
            f"<tr><td>#{c['id']}</td><td>{esc(c['common_name'])}</td><td>{esc(c['peer'])}</td>"
            f"<td>{esc(c['tls_version'])} {esc(c['cipher'])}</td><td>{esc(c['time'])}</td>"
            f'<td><form class="inline" method="post" action="{base}/disconnect">{csrf}'
            f'<input type="hidden" name="id" value="{c["id"]}"><button>Disconnect</button></form></td></tr>'
            for c in snap["clients"]
        )
        event_rows = "".join(
            f"<tr><td>{esc(e.get('time'))}</td><td>{esc(e['event'])}</td><td>{esc(e.get('id', ''))}</td>"
            f"<td>{esc(e.get('common_name', ''))}</td><td>{esc(e.get('peer', ''))}</td>"
            f"<td>{esc(e.get('reason') or ((e.get('tls_version') or '') + ' ' + (e.get('cipher') or '')))}</td></tr>"
            for e in reversed(events[-200:])
        )
        log_text = "\n".join(f"{e['time']} [{e['level']}] {e['message']}" for e in logs[-300:])
        body = (
            self._notice()
            + f"<p>{esc(spec.type)} on port {spec.port} · {esc(get_profile(spec.profile).label)} · TLS {esc(spec.tls_version)}"
            f" · status {self._status_cell(snap)}"
            + (f' · <span class="ko">{esc(snap["error"])}</span>' if snap.get("error") else "")
            + f"</p><p>{action}</p>"
            "<h2>Connected clients</h2><table><tr><th>Id</th><th>CN</th><th>Peer</th><th>TLS</th><th>Since</th><th></th></tr>"
            + clients + "</table>"
            "<h2>Connection events</h2><table><tr><th>Time</th><th>Event</th><th>Id</th><th>CN</th><th>Peer</th><th>Details</th></tr>"
            + event_rows + "</table>"
            f"<h2>Instance log</h2><pre>{esc(log_text)}</pre>"
        )
        self._send(200, self._page(f"Service {name}", body, session, "/services", refresh=3))

    # POST actions

    def _post(self, path: str, form: dict[str, str], session: Session) -> None:
        platform = self.platform
        store = platform.store
        try:
            if path == "/ca/client/create":
                store.create_client_ca(form.get("name", ""), form.get("profile", ""), trust=form.get("trust") == "1")
                return self._back("/ca/client", msg=f"Client CA {form['name']} created")
            if path == "/ca/client/trust":
                store.trust_certificate(form.get("name", ""), form.get("pem", "").encode())
                return self._back("/ca/client", msg="CA certificate trusted")
            if path == "/ca/client/untrust":
                store.untrust(form.get("name", ""))
                return self._back("/ca/client", msg="CA certificate removed from the trusted list")
            if path == "/ca/client/issue":
                csr, public_key = form.get("csr", "").strip(), form.get("public_key", "").strip()
                cn = form.get("cn", "").strip()
                if public_key and not cn:
                    raise ValueError("A common name is required with a public key")
                pem = store.issue_client_certificate(
                    form.get("ca", ""),
                    csr_pem=csr.encode() if csr else None,
                    public_key_pem=public_key.encode() if public_key and not csr else None,
                    common_name=cn or None,
                )
                body = (
                    "<p class=msg>Certificate issued. Copy it to the device.</p>"
                    f"<pre>{esc(pem.decode())}</pre><p><a href=\"/ca/client\">Back</a></p>"
                )
                return self._send(200, self._page("Client certificate", body, session, "/ca/client"))
            if path == "/services/create":
                spec = ServiceSpec(
                    name=form.get("name", ""), type=form.get("type", ""), port=int(form.get("port", "0") or 0),
                    profile=form.get("profile", ""), tls_version=form.get("tls_version", ""),
                )
                platform.add_service(spec)
                return self._back(f"/services/{quote(spec.name)}", msg="Service started")
            if (match := re.fullmatch(r"/services/([^/]+)/(start|stop|remove|disconnect)", path)):
                name, action = unquote(match.group(1)), match.group(2)
                if action == "start":
                    platform.start_service(name)
                    return self._back(f"/services/{quote(name)}", msg="Service started")
                if action == "stop":
                    platform.stop_service(name)
                    return self._back(f"/services/{quote(name)}", msg="Service stopped")
                if action == "remove":
                    platform.remove_service(name)
                    return self._back("/services", msg=f"Service {name} deleted")
                platform.manager.disconnect(name, int(form.get("id", "")))
                return self._back(f"/services/{quote(name)}", msg="Disconnect requested")
        except KeyError as exc:
            raise HttpError(404, str(exc.args[0])) from None
        except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
            fallback = "/ca/client" if path.startswith("/ca/") else "/services"
            return self._back(fallback, err=str(exc))
        raise HttpError(404, "Not found")


def create_console_server(platform: "DemoPlatform") -> DemoHTTPServer:
    """Create the HTTPS console server (TLS 1.3, server authentication only)."""
    settings = platform.settings
    identity = platform.store.ensure_server_identity(settings.console.profile, settings.server_names)
    context = create_tls_only_server_context(Path(identity.certificate), Path(identity.key), "1.3")
    server = DemoHTTPServer((settings.console.bind, settings.console.port), ConsoleHandler)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.platform = platform  # type: ignore[attr-defined]
    server.sessions = {}  # type: ignore[attr-defined]
    return server
