# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""HTTPS administration console (TLS, password login; no client certificate).

Pages are rendered on the server; every state-changing request is a POST that
carries the session's CSRF token.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import logging
import re
import secrets
import time
import unicodedata
from http import cookies
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, quote, unquote, urlencode

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.x509.oid import NameOID

from mtls_demo_helper import __version__
from mtls_demo_helper.config.settings import SERVICE_TYPES, ServiceSpec, default_service_name
from mtls_demo_helper.pki.authority import certificate_pem, fingerprint_sha256
from mtls_demo_helper.profiles import PROFILES, get_profile
from mtls_demo_helper.tls import create_tls_only_server_context
from mtls_demo_helper.web import DemoHTTPServer

if TYPE_CHECKING:
    from mtls_demo_helper.app import DemoPlatform

LOGGER = logging.getLogger(__name__)
MAX_BODY = 256 * 1024
CERTIFICATES_PAGE_SIZE = 25
SESSION_SECONDS = 8 * 3600
COOKIE = "mtls_demo_session"
STYLE = """
:root{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;color:#17233a;background:#f3f6fb;
  line-height:1.5;color-scheme:light}*{box-sizing:border-box}
body{margin:0;display:flex;min-height:100vh}a{color:#1555b0;text-decoration-thickness:1px;text-underline-offset:3px}
a:hover{color:#103b7a}nav{background:#142239;color:#fff;padding:2rem 1rem;flex:0 0 15rem}
nav .brand{padding:0 .75rem 1.8rem}nav .brand b{display:block;letter-spacing:.02em}
nav .version{display:block;color:#d5e0ef;font-size:.85rem}
nav a{display:block;color:#d5e0ef;padding:.7rem .75rem;margin:.2rem 0;border-radius:.5rem;text-decoration:none}
nav a:hover,nav a.on{background:#2c4363;color:#fff}nav a.on{font-weight:700}
nav form{margin:.9rem .75rem}nav button{background:transparent;color:#fff;border:1px solid #aebdd0}
main{padding:2.5rem clamp(1rem,4vw,4rem);flex:1;min-width:0;max-width:100rem}
h1{font-size:clamp(1.7rem,3vw,2.2rem);line-height:1.15;letter-spacing:-.03em;margin:0 0 1.6rem}
h2{font-size:1.15rem;margin:2rem 0 .75rem}p{max-width:80rem}
table{display:block;max-width:100%;overflow-x:auto;border-spacing:0;margin:1rem 0;background:#fff;
  border:1px solid #dce4ef;border-radius:.65rem;box-shadow:0 2px 8px #1c36500a}
td,th{padding:.8rem 1rem;text-align:left;vertical-align:top;border-bottom:1px solid #e6ecf3}
tr:last-child td{border-bottom:0}th{background:#f8fafc;color:#425570;font-size:.78rem;
  text-transform:uppercase;letter-spacing:.04em;white-space:nowrap}td code{overflow-wrap:anywhere}
pre{background:#eaf0f7;border-radius:.5rem;padding:1rem;overflow:auto;max-height:24rem;white-space:pre-wrap;
  overflow-wrap:anywhere}code,textarea{font-family:ui-monospace,Consolas,monospace}
fieldset{margin:1.5rem 0;padding:1.25rem 1.5rem;max-width:50rem;background:#fff;
  border:1px solid #dce4ef;border-radius:.75rem}legend{font-weight:700;padding:0 .4rem}
label{display:block;margin:.8rem 0;font-weight:600}input:not([type=hidden]):not([type=checkbox]),select,textarea{
  display:block;margin-top:.3rem;padding:.6rem .7rem;width:100%;max-width:40rem;border:1px solid #aebed0;
  border-radius:.4rem;background:#fff;color:#17233a;font:inherit}textarea{height:9rem;font-family:ui-monospace,Consolas,monospace}
input[type=checkbox]{width:1rem;height:1rem;vertical-align:middle}
button{font:inherit;font-weight:600;border:1px solid #1555b0;border-radius:.45rem;background:#1555b0;
  color:#fff;padding:.55rem .9rem;cursor:pointer;margin:.2rem 0}button:hover{background:#103b7a}
button:disabled{opacity:.7;cursor:wait}form.inline{display:inline}
:focus-visible{outline:3px solid #f59e0b;outline-offset:3px}
.skip{position:absolute;left:-10000px;top:.5rem;background:#fff;padding:.5rem;z-index:10}
.skip:focus{left:.5rem}.ok,.ko,.status{display:inline-block;border-radius:999px;padding:.2rem .65rem;
  font-size:.84rem;font-weight:700;background:#e8eef5;color:#35485f}
.ok{background:#d8f5e8;color:#075c3d}.ko{background:#fee5e3;color:#96251e}
.warn,.err,.msg{padding:.85rem 1rem;border-radius:.5rem;border-left:4px solid}
.warn{background:#fff5d5;border-color:#a76500;color:#613d00}.err{background:#feeae9;border-color:#b52f24;color:#81251e}
.msg{background:#def6eb;border-color:#08784f;color:#075c3d}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(12rem,1fr));gap:1rem}
.stat{background:#fff;border:1px solid #dce4ef;border-radius:.75rem;padding:1.2rem;box-shadow:0 2px 8px #1c36500a}
.stat-label{color:#425570;font-size:.9rem}.stat-value{display:block;font-size:1.8rem;font-weight:700;line-height:1.2;margin-top:.4rem}
summary{cursor:pointer;color:#1555b0;font-weight:600}.copy-result{margin-left:.5rem;font-size:.85rem}
.api-key-field{display:flex;align-items:center;gap:.4rem;min-width:18rem}
.api-key-field input:not([type=hidden]){min-width:0;margin:0;font-family:ui-monospace,Consolas,monospace}
.api-key-field button{flex:none}
@media(max-width:760px){body{display:block}nav{padding:1rem}nav .brand{padding:.2rem .5rem .7rem}
  nav a{display:inline-block;margin:.15rem}nav form{display:inline-block;margin:.15rem .5rem}
  main{padding:1.5rem 1rem}td,th{padding:.65rem}}
"""

SCRIPT = """
const serviceForm = document.querySelector('form[data-service-create]');
if (serviceForm) {
  const name = serviceForm.elements.name;
  const type = serviceForm.elements.type;
  const profile = serviceForm.elements.profile;
  const mode = serviceForm.elements.mqtt_mode;
  let edited = false;
  name.addEventListener('input', () => { edited = true; });
  const suggestName = () => {
    if (edited) return;
    const option = type.value === 'mqtt' ? mode.selectedOptions[0] : type.selectedOptions[0];
    name.value = option.dataset.namePrefix + '-' + profile.value;
  };
  [type, profile, mode].forEach(input => input.addEventListener('change', suggestName));
}
document.querySelectorAll('form[data-confirm]').forEach(form => {
  form.addEventListener('submit', event => {
    if (!window.confirm(form.dataset.confirm)) event.preventDefault();
  });
});
document.querySelectorAll('form').forEach(form => {
  form.addEventListener('submit', event => {
    if (event.defaultPrevented) return;
    const button = event.submitter;
    if (button && button.tagName === 'BUTTON') {
      button.textContent = 'Working…';
      setTimeout(() => { button.disabled = true; }, 0);
    }
  });
});
document.querySelectorAll('details > pre, pre[data-copy]').forEach(pre => {
  const button = document.createElement('button');
  const result = document.createElement('span');
  button.type = 'button';
  button.textContent = 'Copy';
  result.className = 'copy-result';
  result.setAttribute('role', 'status');
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      result.textContent = 'Copied.';
    } catch (error) {
      result.textContent = 'Copy failed. Select and copy the text manually.';
    }
  });
  pre.insertAdjacentElement('afterend', button);
  button.insertAdjacentElement('afterend', result);
});
document.querySelectorAll('input[data-api-key]').forEach(input => {
  const toggle = document.createElement('button');
  const copy = document.createElement('button');
  const result = document.createElement('span');
  toggle.type = 'button';
  toggle.textContent = '👁';
  toggle.setAttribute('aria-label', 'Show API key');
  toggle.setAttribute('aria-pressed', 'false');
  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-label', show ? 'Hide API key' : 'Show API key');
    toggle.setAttribute('aria-pressed', String(show));
  });
  copy.type = 'button';
  copy.textContent = 'Copy';
  copy.setAttribute('aria-label', 'Copy API key');
  result.className = 'copy-result';
  result.setAttribute('role', 'status');
  copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(input.value);
      result.textContent = 'Copied.';
    } catch (error) {
      result.textContent = 'Copy failed. Show the key and copy it manually.';
    }
  });
  input.insertAdjacentElement('afterend', toggle);
  toggle.insertAdjacentElement('afterend', copy);
  input.parentElement.insertAdjacentElement('afterend', result);
});
const refreshSeconds = Number(document.body.dataset.refresh);
if (refreshSeconds > 0) {
  let lastInteraction = 0;
  ['pointermove', 'keydown', 'touchstart'].forEach(name => {
    document.addEventListener(name, () => { lastInteraction = Date.now(); }, {passive: true});
  });
  setInterval(() => {
    const active = document.activeElement;
    if (!document.hidden && (active === document.body || active === document.documentElement)
        && Date.now() - lastInteraction > 10000
        && !document.querySelector('[data-mqtt-publish] input[name="identity"]:not(:placeholder-shown), [data-mqtt-publish] textarea:not(:placeholder-shown)')
        && !document.querySelector('details[open]') && !String(window.getSelection())) {
      window.location.reload();
    }
  }, refreshSeconds * 1000);
}
"""
SCRIPT_HASH = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode("ascii")


class HttpError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def api_key_field(secret: str) -> str:
    return (
        f'<div class="api-key-field"><input type="password" value="{esc(secret)}" '
        'readonly data-api-key aria-label="API key" autocomplete="off"></div>'
        f'<noscript><details><summary>Show API key</summary><pre>{esc(secret)}</pre></details></noscript>'
    )


class Session:
    def __init__(self) -> None:
        self.csrf = secrets.token_urlsafe(24)
        self.api_key_nonce = secrets.token_urlsafe(24)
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
        if self.path.split("?", 1)[0].startswith("/api/"):
            return
        LOGGER.debug("console request from %s", self.address_string())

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
            "Content-Security-Policy",
            f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{SCRIPT_HASH}'; "
            "form-action 'self'; base-uri 'none'"
        )
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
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
        if path == "/api" or path.startswith("/api/"):
            return self._api(method, path)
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
            LOGGER.exception("Console request failed")
            self._send(500, self._page("Error", '<p class="err">Internal error; see the console log.</p>', None, ""))

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def do_PATCH(self) -> None:  # noqa: N802
        self._dispatch("PATCH")

    def do_HEAD(self) -> None:  # noqa: N802
        self._dispatch("HEAD")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._dispatch("OPTIONS")

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        if getattr(self, "path", "").split("?", 1)[0].startswith("/api/"):
            status = 405 if code == 501 else code
            self._json(status, {"error": "Method not allowed" if status == 405 else "Invalid request"},
                       {"Allow": "POST"} if status == 405 else None)
        else:
            super().send_error(code, message, explain)

    def _json(self, status: int, value: dict, headers: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(value, ensure_ascii=True).encode("utf-8"),
                   "application/json; charset=utf-8", headers)

    def _api(self, method: str, path: str) -> None:
        try:
            if path not in ("/api/v1/certificates", "/api/v1/trusted-client-cas"):
                raise HttpError(404, "Not found")
            if method != "POST":
                raise HttpError(405, "Method not allowed")
            auth = self.headers.get_all("Authorization", [])
            if len(auth) != 1 or not re.fullmatch(r"Bearer [A-Za-z0-9_-]{43}", auth[0], re.IGNORECASE):
                raise HttpError(401, "Invalid API key")
            token = auth[0][7:]
            if not self.platform.api_keys.valid(token):
                raise HttpError(401, "Invalid API key")
            data, pem_key = self._api_request(path)
            with self.platform.api_keys.authorized(token) as authorized:
                if not authorized:
                    raise HttpError(401, "Invalid API key")
                try:
                    with self.platform.lock:
                        if path == "/api/v1/trusted-client-cas":
                            self.platform.store.trust_certificate(data["name"], data["certificate"].encode("ascii"))
                        else:
                            certificate = self.platform.store.issue_client_certificate(
                                data["ca"], csr_pem=data["csr"].encode("ascii") if pem_key == "csr" else None,
                                public_key_pem=data["public_key"].encode("ascii") if pem_key == "public_key" else None,
                                common_name=data.get("common_name"),
                            )
                except FileExistsError:
                    raise HttpError(409, "A trusted CA with this name already exists") from None
                except KeyError:
                    raise HttpError(404, "Unknown client CA") from None
                except (ValueError, TypeError, UnicodeEncodeError, UnsupportedAlgorithm):
                    message = "Invalid trusted CA certificate or name" if path == "/api/v1/trusted-client-cas" else (
                        "Invalid certificate request"
                    )
                    raise HttpError(400, message) from None
            if path == "/api/v1/trusted-client-cas":
                self._json(201, {"name": data["name"]})
            else:
                self._json(200, {"certificate": certificate.decode("ascii")})
        except HttpError as exc:
            headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else (
                {"Allow": "POST"} if exc.status == 405 else None
            )
            self._json(exc.status, {"error": exc.message}, headers)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            LOGGER.exception("Certificate API internal error")
            self._json(500, {"error": "Internal error"})

    def _api_request(self, path: str) -> tuple[dict, str | None]:
        if self.headers.get_all("Transfer-Encoding"):
            raise HttpError(400, "Transfer-Encoding is not supported")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or len(lengths[0]) > 9 or not re.fullmatch(r"[0-9]+", lengths[0]):
            raise HttpError(400, "Invalid Content-Length")
        length = int(lengths[0])
        if length > MAX_BODY:
            raise HttpError(413, "Request too large")
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or types[0].split(";", 1)[0].strip().lower() != "application/json":
            raise HttpError(415, "Content-Type must be application/json")

        def object_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("Duplicate JSON field")
                result[key] = value
            return result

        raw = self.rfile.read(length)
        if len(raw) != length:
            raise HttpError(400, "Incomplete body")
        try:
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise HttpError(400, "Invalid JSON") from None
        if path == "/api/v1/trusted-client-cas":
            if not isinstance(data, dict) or set(data) != {"name", "certificate"} or not all(
                isinstance(value, str) and value for value in data.values()
            ):
                raise HttpError(400, "Provide name and certificate") from None
            return data, None
        if not isinstance(data, dict) or set(data) not in (
            {"ca", "csr"}, {"ca", "public_key", "common_name"}
        ) or not all(isinstance(value, str) and value for value in data.values()):
            raise HttpError(400, "Provide ca and either csr or public_key and common_name")
        pem_key = "csr" if "csr" in data else "public_key"
        label = r"(?:NEW )?CERTIFICATE REQUEST" if pem_key == "csr" else r"(?:RSA )?PUBLIC KEY"
        if not re.fullmatch(
            r"[ \t\r\n]*-----BEGIN (" + label + r")-----\r?\n[A-Za-z0-9+/=\r\n]+"
            r"-----END \1-----[ \t\r\n]*", data[pem_key], re.ASCII
        ):
            raise HttpError(400, "Invalid PEM")
        try:
            if pem_key == "csr":
                csr = x509.load_pem_x509_csr(data["csr"].encode("ascii"))
                names = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                if len(names) != 1:
                    raise ValueError("CSR must have exactly one common name")
                cn = names[0].value
            else:
                cn = data["common_name"]
            if not cn.strip() or len(cn.strip()) > 64 or any(unicodedata.category(c).startswith("C") for c in cn):
                raise ValueError("Invalid common name")
        except (ValueError, TypeError, UnicodeEncodeError, UnsupportedAlgorithm):
            raise HttpError(400, "Invalid certificate request") from None
        return data, pem_key

    # Layout

    def _page(self, title: str, body: str, session: Session | None, active: str, refresh: int = 0,
              *, noscript_refresh: bool = True) -> bytes:
        meta = f'<noscript><meta http-equiv="refresh" content="{refresh}"></noscript>' if refresh and noscript_refresh else ""
        nav = ""
        if session is not None:
            def link(href: str, label: str) -> str:
                return f'<a href="{href}"{" class=on aria-current=page" if href == active else ""}>{esc(label)}</a>'
            nav = (
                f'<nav><div class="brand"><b>mtls-demo-helper</b><span class="version">'
                f'Version {esc(__version__)}</span></div>' + link("/", "Dashboard")
                + link("/ca/server", "Server Certificates") + link("/ca/client", "Trusted Client CAs")
                + link("/client-certificates", "Client Certificates")
                + link("/api-keys", "API keys")
                + link("/services", "Services")
                + link("/about", "About")
                + f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(session.csrf)}">'
                "<button>Log out</button></form></nav>"
            )
        return (
            f'<!doctype html><html lang="en"><head><meta charset=utf-8>'
            f'<meta name="viewport" content="width=device-width, initial-scale=1">{meta}<title>{esc(title)}</title>'
            f'<style>{STYLE}</style></head><body data-refresh="{refresh}"><a class="skip" href="#main">Skip to content</a>'
            f'{nav}<main id="main"><h1>{esc(title)}</h1>'
            '<noscript><p class="warn">JavaScript is disabled: copy buttons and action confirmations '
            f'are unavailable.</p></noscript>{body}</main><script>{SCRIPT}</script></body></html>'
        ).encode()

    @staticmethod
    def _csrf(session: Session) -> str:
        return f'<input type="hidden" name="csrf" value="{esc(session.csrf)}">'

    def _notice(self) -> str:
        query = self.path.split("?", 1)[1] if "?" in self.path else ""
        data = parse_qs(query)
        out = ""
        if "msg" in data:
            out += f'<p class="msg" role="status">{esc(data["msg"][0])}</p>'
        if "err" in data:
            out += f'<p class="err" role="alert">{esc(data["err"][0])}</p>'
        return out

    def _back(self, path: str, *, msg: str = "", err: str = "") -> None:
        key, text = ("err", err) if err else ("msg", msg)
        self._redirect(f"{path}?{key}={quote(text)}" if text else path)

    # Login

    def _login_page(self, error: str = "") -> None:
        body = (
            (f'<p class="err">{esc(error)}</p>' if error else "")
            + '<form method="post" action="/login"><label>User <input name="username" autocomplete="username" autofocus></label>'
            '<label>Password <input name="password" type="password" autocomplete="current-password"></label><button>Log in</button></form>'
        )
        self._send(200, self._page("Log in", body, None, ""))

    def _login(self) -> None:
        form = self._form()
        console = self.platform.settings.console
        ok = hmac.compare_digest(form.get("username", ""), console.username)
        ok = hmac.compare_digest(form.get("password", "").encode("utf-8"), console.password.encode("utf-8")) and ok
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
        if path == "/client-certificates":
            return self._client_certificates(session)
        if path == "/services":
            return self._services(session)
        if path == "/api-keys":
            return self._api_keys(session)
        if path == "/about":
            body = f"<p>mtls-demo-helper</p><p>Version: {esc(__version__)}</p>"
            return self._send(200, self._page("About", body, session, "/about"))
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
        if (match := re.fullmatch(r"/download/issued-client/([0-9]+)\.crt", path)):
            try:
                pem = self.platform.store.issued_client_certificate(int(match.group(1)))
            except KeyError:
                raise HttpError(404, "Unknown client certificate") from None
            return self._download(pem, f"client-certificate-{match.group(1)}.crt")
        raise HttpError(404, "Not found")

    def _api_keys(self, session: Session) -> None:
        csrf = self._csrf(session)
        rows = "".join(
            f"<tr><td><code>{esc(identifier)}</code></td><td>{esc(created)}</td>"
            f"<td>{api_key_field(secret)}</td>"
            f'<td><form method="post" action="/api-keys/edit">{csrf}'
            f'<input type="hidden" name="id" value="{esc(identifier)}">'
            f'<label>Description <input name="description" maxlength="512" value="{esc(description)}"></label>'
            "<button>Save</button></form></td>"
            f'<td><form method="post" action="/api-keys/revoke" data-confirm="Revoke this API key?">{csrf}'
            f'<input type="hidden" name="id" value="{esc(identifier)}"><button>Revoke</button></form></td></tr>'
            for identifier, created, _name, description, secret in self.platform.api_keys.details()
        )
        body = (
            self._notice()
            + '<p class="warn">API keys are stored in plaintext in the YAML configuration. '
            "Protect access to this file and its backups. Every API key can issue client certificates "
            "and add trusted client CAs for all mTLS services.</p>"
            f'<form method="post" action="/api-keys/create">{csrf}'
            f'<input type="hidden" name="nonce" value="{esc(session.api_key_nonce)}">'
            "<button>Generate key</button></form>"
            "<table><tr><th>Identifier</th><th>Created</th><th>API key</th><th>Description</th><th>Action</th></tr>"
            + rows + "</table>"
        )
        self._send(200, self._page("API keys", body, session, "/api-keys"))

    def _download(self, pem: bytes, filename: str) -> None:
        self._send(200, pem, "application/x-pem-file", {"Content-Disposition": f'attachment; filename="{filename}"'})

    def _status_cell(self, snapshot: dict) -> str:
        css = {"running": "ok", "failed": "ko"}.get(snapshot["status"], "status")
        return f'<span class="{css}">{esc(snapshot["status"])}</span>'

    def _dashboard(self, session: Session) -> None:
        platform = self.platform
        rows = []
        runtimes = {r.spec.name: r for r in platform.manager.runtimes()}
        running = 0
        clients = 0
        events = []
        for spec in platform.settings.services:
            runtime = runtimes.get(spec.name)
            snap = runtime.snapshot() if runtime else {"status": "stopped", "clients": [], "error": None}
            running += snap["status"] == "running"
            clients += len(snap["clients"])
            if runtime:
                with runtime.lock:
                    events.extend((event.copy(), spec.name) for event in runtime.events)
            action = "stop" if snap["status"] in ("starting", "running") else "start"
            action_label = action.capitalize()
            rows.append(
                f'<tr><td><a href="/services/{quote(spec.name)}">{esc(spec.name)}</a></td><td>{esc(spec.type)}</td>'
                f"<td>{spec.port}</td><td>{esc(get_profile(spec.profile).label)}</td><td>TLS {esc(spec.tls_version)}</td>"
                f"<td>{self._status_cell(snap)}</td><td>{len(snap['clients'])}</td>"
                f'<td><form class="inline" method="post" action="/services/{quote(spec.name)}/{action}">'
                f'{self._csrf(session)}<input type="hidden" name="return_to" value="dashboard">'
                f'<button aria-label="{action_label} {esc(spec.name)}">{action_label}</button></form></td></tr>'
            )
        ca = platform.settings.ca_download
        cards = (
            ("Running services", f"{running} / {len(platform.settings.services)}"),
            ("Connected clients", str(clients)),
            ("Trusted client CAs", str(len(platform.store.trusted_certificates()))),
            ("Server Certificates", str(len(PROFILES))),
        )
        stats = "".join(
            f'<div class="stat"><span class="stat-label">{esc(label)}</span>'
            f'<span class="stat-value">{esc(value)}</span></div>'
            for label, value in cards
        )
        latest = sorted(events, key=lambda item: str(item[0].get("time") or ""), reverse=True)[:5]
        event_rows = "".join(
            f"<tr><td>{esc(event.get('time'))}</td>"
            f'<td><a href="/services/{quote(name)}">{esc(name)}</a></td>'
            f"<td>{esc(event.get('event'))}</td><td>{esc(event.get('common_name') or event.get('peer'))}</td></tr>"
            for event, name in latest
        )
        body = (
            self._notice()
            + f'<section class="stats" aria-label="Overview">{stats}</section>'
            + "<h2>Services</h2><table><tr><th>Name</th><th>Type</th><th>Port</th><th>Profile</th><th>TLS</th><th>Status</th><th>Clients</th><th>Action</th></tr>"
            + "".join(rows) + "</table>"
            + (f"<p>No service defined. <a href=\"/services\">Create one</a>.</p>" if not rows else "")
            + "<h2>Recent events</h2>"
            + ('<table><tr><th>Time</th><th>Service</th><th>Event</th><th>Client</th></tr>'
               + event_rows + "</table>" if latest else "<p>No recent events.</p>")
            + f"<p>Server CA download (HTTP, educational only): port {ca.port}, <code>GET /ca/&lt;profile&gt;</code></p>"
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
        self._send(200, self._page("Server Certificates", self._notice() + body, session, "/ca/server"))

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
                f'<td><form class="inline" method="post" action="/ca/client/untrust" '
                f'data-confirm="Remove trust for this client CA?">{csrf}'
                f'<input type="hidden" name="name" value="{esc(path.stem)}"><button>Remove</button></form></td></tr>'
            )
        profiles = "".join(f'<option value="{p.id}">{esc(p.label)}</option>' for p in PROFILES.values())
        cas = "".join(f"<option>{esc(n)}</option>" for n in store.list_client_cas())
        body = (
            "<h2>Local Client CAs for tests</h2>"
            "<table><tr><th>Name</th><th>Profile</th><th>SHA-256 fingerprint</th><th>Trust</th><th>Certificate</th></tr>"
            + "".join(rows) + "</table>"
            f'<fieldset><legend>Create a Client CA for tests</legend>'
            f'<form method="post" action="/ca/client/create">{csrf}'
            '<label>Name <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"></label>'
            f"<label>Profile <select name=profile>{profiles}</select></label>"
            '<label><input type="checkbox" name="trust" value="1" checked> Trust this CA for all mTLS services</label>'
            "<button>Create</button></form></fieldset>"
            f'<fieldset><legend>Issue a test client certificate</legend>'
            f'<form method="post" action="/ca/client/issue">{csrf}'
            f"<label>CA <select name=ca>{cas}</select></label>"
            "<label>CSR (PEM; proves possession of the key)<br><textarea name=csr></textarea></label>"
            "<p>or</p>"
            "<label>Public key (PEM)<br><textarea name=public_key></textarea></label>"
            "<label>Common name (required with a public key) <input name=cn></label>"
            '<p class="warn">A bare public key does not prove that the requester holds the private key.</p>'
            "<button>Issue</button></form></fieldset>"
            "<h2>Trusted Client CAs</h2>"
            "<p>Clients presenting a certificate signed by one of these CAs are accepted by every mTLS service.</p>"
            "<table><tr><th>Name</th><th>Subject</th><th>SHA-256 fingerprint</th><th></th></tr>"
            + "".join(trusted_rows) + "</table>"
            f'<fieldset><legend>Upload a new Trusted Client CA certificate</legend>'
            f'<form method="post" action="/ca/client/trust">{csrf}'
            '<label>Name <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"></label>'
            "<label>CA certificate (PEM)<br><textarea name=pem required></textarea></label>"
            "<button>Trust</button></form></fieldset>"
        )
        self._send(200, self._page("Trusted Client CAs", self._notice() + body, session, "/ca/client"))

    def _client_certificates(self, session: Session) -> None:
        params = parse_qs(self.path.partition("?")[2], keep_blank_values=True)
        query = params.get("q", [""])[0].strip()
        page_text = params.get("page", ["1"])[0]
        if len(query) > 256:
            raise HttpError(400, "Search text must be at most 256 characters")
        if not re.fullmatch(r"[0-9]{1,18}", page_text) or int(page_text) < 1:
            raise HttpError(400, "Page must be a positive integer")
        result = self.platform.store.search_issuance_history(query, int(page_text), CERTIFICATES_PAGE_SIZE)
        rows = "".join(
            f"<tr><td>{esc(event.issued_at.isoformat(timespec='seconds'))}</td>"
            f"<td>{esc(event.ca_name)}</td><td>{esc(event.subject)}</td>"
            f'<td><code>{event.serial:x}</code></td><td><a href="/download/issued-client/{event.id}.crt">'
            "download</a></td></tr>"
            for event in result.entries
        )
        def page_link(page: int, label: str) -> str:
            target = "/client-certificates?" + urlencode({"q": query, "page": page})
            return f'<a href="{esc(target)}">{label}</a>'

        navigation = (
            (page_link(result.page - 1, "Previous") + " " if result.page > 1 else "")
            + f"Page {result.page} of {result.pages}"
            + (" " + page_link(result.page + 1, "Next") if result.page < result.pages else "")
        )
        body = (
            "<p>Client certificates issued through the console or API, newest first.</p>"
            '<form method="get" action="/client-certificates">'
            f'<label>Search CA, subject, serial or date <input name="q" value="{esc(query)}" maxlength="256"></label>'
            '<button type="submit">Search</button> <a href="/client-certificates">Clear</a></form>'
            f"<p>{result.total} matching certificates</p>"
            + ('<table><tr><th>Issued (UTC)</th><th>CA</th><th>Subject</th><th>Serial</th>'
               "<th>Certificate</th></tr>" + rows + "</table>"
               if rows else "<p>No matching client certificates.</p>" if query else "<p>No client certificates issued yet.</p>")
            + f'<p aria-label="Certificate pages">{navigation}</p>'
        )
        self._send(200, self._page("Client Certificates", body, session, "/client-certificates"))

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
        first_profile = next(iter(PROFILES.values())).id

        def prefix(kind: str, mode: str = "generic") -> str:
            return default_service_name(kind, first_profile, mode).removesuffix("-" + first_profile)

        types = "".join(
            f'<option data-name-prefix="{esc(prefix(t))}">{esc(t)}</option>' for t in SERVICE_TYPES
        )
        profiles = "".join(f'<option value="{p.id}">{esc(p.label)}</option>' for p in PROFILES.values())
        modes = "".join(
            f'<option value="{mode}" data-name-prefix="{esc(prefix("mqtt", mode))}">{label}</option>'
            for mode, label in (("generic", "Generic"), ("aws", "AWS IoT"), ("azure", "Azure IoT Hub"))
        )
        initial_name = default_service_name(SERVICE_TYPES[0], first_profile)
        body = (
            "<table><tr><th>Name</th><th>Type</th><th>Port</th><th>Profile</th><th>TLS</th><th>Status</th></tr>"
            + "".join(rows) + "</table>"
            f'<fieldset><legend>New service instance</legend><form method="post" action="/services/create" data-service-create>{self._csrf(session)}'
            f'<label>Name <input name="name" value="{esc(initial_name)}" pattern="[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}"></label>'
            f"<label>Type <select name=type>{types}</select></label>"
            '<label>Port <input name="port" type="number" min="1" max="65535" required></label>'
            f"<label>Profile (one per port) <select name=profile>{profiles}</select></label>"
            '<label>TLS version <select name=tls_version><option value="">profile default</option><option>1.3</option><option>1.2</option><option>1.2-1.3</option></select>'
            " (ML-DSA requires 1.3; ECDSA-secp256k1 requires 1.2)</label>"
            '<label>MQTT broker mode (ignored for other service types) '
            f'<select name="mqtt_mode">{modes}</select></label>'
            '<label>MQTT echo delay in seconds (ignored for other service types) '
            '<input name="mqtt_echo_delay" type="number" min="0" step="any" placeholder="3"></label>'
            "<button>Create and start</button></form></fieldset>"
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
            snap = {"status": "stopped", "clients": [], "error": None, "mqtt_messages": []}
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
            f' <form class="inline" method="post" action="{base}/remove" '
            f'data-confirm="Delete this service?">{csrf}<button>Delete</button></form>'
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
        mqtt_controls = ""
        if spec.type == "mqtt":
            message_rows = "".join(
                f"<tr><td>{esc(message['time'])}</td><td>{esc(message['identity'])}</td>"
                f"<td><code>{esc(message['topic'])}</code></td><td><pre>{esc(message['payload'])}</pre></td></tr>"
                for message in reversed(snap.get("mqtt_messages", []))
            )
            mqtt_controls = (
                "<h2>Publish C2D message</h2>"
                "<p>Publish UTF-8 text (up to 65,536 bytes) to the device's C2D topic for this MQTT mode. "
                "The device must be subscribed to receive it.</p>"
                f'<form method="post" action="{base}/publish" data-mqtt-publish>{csrf}'
                '<label>Device identity <input name="identity" placeholder="Device identity" required></label>'
                '<label>Message <textarea name="payload" placeholder="Message" required></textarea></label>'
                "<button>Publish</button></form>"
                "<h2>Recent D2C messages</h2>"
                "<p>Showing previews of the last 100 messages received since this service started. "
                f'<a href="{base}">Refresh</a></p>'
                "<table><tr><th>Time</th><th>Device identity</th><th>Topic</th><th>Message preview</th></tr>"
                + message_rows + "</table>"
            )
        body = (
            self._notice()
            + f"<p>{esc(spec.type)} on port {spec.port} · {esc(get_profile(spec.profile).label)} · TLS {esc(spec.tls_version)}"
            + (f" · MQTT mode {esc(spec.options.get('mode', 'generic'))}" if spec.type == "mqtt" else "")
            +
            f" · status {self._status_cell(snap)}"
            + (f' · <span class="ko">{esc(snap["error"])}</span>' if snap.get("error") else "")
            + f"</p><p>{action}</p>"
            + mqtt_controls
            +
            "<h2>Connected clients</h2><table><tr><th>Id</th><th>CN</th><th>Peer</th><th>TLS</th><th>Since</th><th></th></tr>"
            + clients + "</table>"
            "<h2>Connection events</h2><table><tr><th>Time</th><th>Event</th><th>Id</th><th>CN</th><th>Peer</th><th>Details</th></tr>"
            + event_rows + "</table>"
            f"<h2>Instance log</h2><pre>{esc(log_text)}</pre>"
        )
        self._send(200, self._page(f"Service {name}", body, session, "/services", refresh=3,
                                   noscript_refresh=spec.type != "mqtt"))

    # POST actions

    def _post(self, path: str, form: dict[str, str], session: Session) -> None:
        platform = self.platform
        store = platform.store
        dashboard_action = (
            form.get("return_to") == "dashboard"
            and re.fullmatch(r"/services/[^/]+/(start|stop)", path) is not None
        )
        try:
            if path == "/api-keys/create":
                with platform.lock:
                    if not hmac.compare_digest(form.get("nonce", ""), session.api_key_nonce):
                        raise HttpError(409, "This key request has already been used; reload the page")
                    session.api_key_nonce = secrets.token_urlsafe(24)
                identifier, secret = platform.api_keys.create()
                body = (
                    "<p class=warn>This key is stored in the YAML configuration and can be viewed again from the API keys page.</p>"
                    f"<p>Identifier: <code>{esc(identifier)}</code></p>"
                    f"{api_key_field(secret)}"
                    '<p><a href="/api-keys">Back</a></p>'
                )
                return self._send(200, self._page("New API key", body, session, "/api-keys"))
            if path == "/api-keys/revoke":
                if not platform.api_keys.revoke(form.get("id", "")):
                    raise HttpError(404, "Unknown API key")
                return self._redirect("/api-keys")
            if path == "/api-keys/edit":
                if not platform.api_keys.edit(form.get("id", ""), None, form.get("description", "")):
                    raise HttpError(404, "Unknown API key")
                return self._back("/api-keys", msg="API key details updated")
            if path == "/ca/client/create":
                with platform.lock:
                    store.create_client_ca(form.get("name", ""), form.get("profile", ""), trust=form.get("trust") == "1")
                return self._back("/ca/client", msg=f"Client CA {form['name']} created")
            if path == "/ca/client/trust":
                with platform.lock:
                    store.trust_certificate(form.get("name", ""), form.get("pem", "").encode())
                return self._back("/ca/client", msg="CA certificate trusted")
            if path == "/ca/client/untrust":
                with platform.lock:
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
                    f'<pre data-copy>{esc(pem.decode())}</pre><p><a href="/ca/client">Back</a></p>'
                )
                return self._send(200, self._page("Client certificate", body, session, "/ca/client"))
            if path == "/services/create":
                options = {}
                service_type = form.get("type", "")
                profile = form.get("profile", "")
                if service_type == "mqtt":
                    options["mode"] = form.get("mqtt_mode", "generic")
                    if form.get("mqtt_echo_delay", "").strip():
                        options["echo_delay"] = float(form["mqtt_echo_delay"])
                name = form.get("name", "")
                if not name.strip() and service_type in SERVICE_TYPES:
                    name = default_service_name(service_type, profile, options.get("mode", "generic"))
                spec = ServiceSpec(
                    name=name, type=service_type, port=int(form.get("port", "0") or 0),
                    profile=profile, tls_version=form.get("tls_version", ""),
                    options=options,
                )
                platform.add_service(spec)
                return self._back(f"/services/{quote(spec.name)}", msg="Service started")
            if (match := re.fullmatch(r"/services/([^/]+)/(start|stop|remove|disconnect|publish)", path)):
                name, action = unquote(match.group(1)), match.group(2)
                if action == "publish":
                    try:
                        topic = platform.manager.publish_mqtt(name, form.get("identity", ""), form.get("payload", ""))
                        return self._back(f"/services/{quote(name)}", msg=f"Published to {topic}")
                    except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
                        return self._back(f"/services/{quote(name)}", err=str(exc))
                if action == "start":
                    platform.start_service(name)
                    return self._back("/" if dashboard_action else f"/services/{quote(name)}", msg="Service started")
                if action == "stop":
                    platform.stop_service(name)
                    return self._back("/" if dashboard_action else f"/services/{quote(name)}", msg="Service stopped")
                if action == "remove":
                    platform.remove_service(name)
                    return self._back("/services", msg=f"Service {name} deleted")
                platform.manager.disconnect(name, int(form.get("id", "")))
                return self._back(f"/services/{quote(name)}", msg="Disconnect requested")
        except KeyError as exc:
            raise HttpError(404, str(exc.args[0])) from None
        except (ValueError, RuntimeError, TimeoutError, OSError) as exc:
            fallback = "/" if dashboard_action else "/ca/client" if path.startswith("/ca/") else (
                "/api-keys" if path.startswith("/api-keys") else "/services"
            )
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
