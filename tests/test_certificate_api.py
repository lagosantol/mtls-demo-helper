# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
import base64
import hashlib
import concurrent.futures
import http.client
import json
import logging
import re
import sqlite3
import threading

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mtls_demo_helper.app import DemoPlatform
from mtls_demo_helper.config.settings import ConfigError, ServiceSpec, Settings, load_settings
from test_services import Device
from test_web import Browser, free_port, platform

TRUSTED_CA_PATH = "/api/v1/trusted-client-cas"


def api(platform, token=None, body=None, method="POST", path="/api/v1/certificates", content_type="application/json"):
    browser = Browser(platform)
    conn = http.client.HTTPSConnection("127.0.0.1", platform.settings.console.port, context=browser.context, timeout=30)
    headers = {"Content-Type": content_type}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    content_type = response.getheader("Content-Type")
    status = response.status
    data = json.loads(response.read())
    conn.close()
    assert content_type.startswith("application/json")
    return status, data


def key_material():
    key = ed25519.Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")]))
        .sign(key, None)
        .public_bytes(serialization.Encoding.PEM)
    )
    return key, public.decode(), csr.decode()


def test_api_registers_trusted_ca_for_new_connections(platform, tmp_path):
    identifier, token = platform.api_keys.create()
    platform.store.create_client_ca("external", "ecdsa-secp256r1", trust=False)
    certificate = platform.store.client_ca("external").certificate.public_bytes(serialization.Encoding.PEM).decode()
    port = free_port()
    platform.add_service(ServiceSpec(
        name="echo", type="tcp-echo", port=port, profile="ecdsa-secp256r1", tls_version="1.3"
    ))
    device = Device(platform, tmp_path, "external", "ecdsa-secp256r1", "api-client")
    assert device.run(platform, port, "ecdsa-secp256r1", "1.3").get("reply") != "hello"
    body = json.dumps({"name": "external-trusted", "certificate": certificate})
    assert api(platform, None, body, path=TRUSTED_CA_PATH)[0] == 401
    assert api(platform, "wrong", body, path=TRUSTED_CA_PATH)[0] == 401
    assert not platform.store.trusted_certificates()
    assert api(platform, token, body, path=TRUSTED_CA_PATH) == (201, {"name": "external-trusted"})
    assert (platform.store.trusted_dir / "external-trusted.crt").read_text() == certificate
    browser = Browser(platform)
    browser.login(platform.test_password)
    assert "external-trusted" in browser.request("GET", "/ca/client")[1]
    assert device.run(platform, port, "ecdsa-secp256r1", "1.3")["ok"]
    assert api(platform, token, body, path=TRUSTED_CA_PATH)[0] == 409
    assert platform.api_keys.revoke(identifier)
    assert api(platform, token, body, path=TRUSTED_CA_PATH)[0] == 401


def test_api_trusted_ca_validation_and_conflicts(platform):
    _, token = platform.api_keys.create()
    authority = platform.store.create_client_ca("local", "ed25519", trust=False)
    certificate = authority.certificate.public_bytes(serialization.Encoding.PEM).decode()
    _, public, _ = key_material()
    leaf = platform.store.issue_client_certificate(
        "local", public_key_pem=public.encode(), common_name="device"
    ).decode()
    valid = {"name": "external", "certificate": certificate}
    for body in (
        "{", "[]", '{"name":"external","name":"other","certificate":"x"}',
        json.dumps({"name": "external"}), json.dumps({**valid, "extra": True}),
        json.dumps({**valid, "name": "../external"}), json.dumps({**valid, "name": ""}),
        json.dumps({**valid, "certificate": 5}), json.dumps({**valid, "certificate": "invalid"}),
        json.dumps({**valid, "certificate": certificate + certificate}),
        json.dumps({**valid, "certificate": leaf}), json.dumps({**valid, "certificate": "\ud800"}),
    ):
        assert api(platform, token, body, path=TRUSTED_CA_PATH)[0] == 400
    assert api(platform, token, json.dumps(valid), path=TRUSTED_CA_PATH, content_type="text/plain")[0] == 415
    assert api(platform, token, method="GET", path=TRUSTED_CA_PATH)[0] == 405
    browser = Browser(platform)
    conn = http.client.HTTPSConnection("127.0.0.1", platform.settings.console.port, context=browser.context, timeout=30)
    conn.putrequest("POST", TRUSTED_CA_PATH)
    conn.putheader("Authorization", "Bearer " + token)
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(256 * 1024 + 1))
    conn.endheaders()
    response = conn.getresponse()
    assert response.status == 413 and "error" in json.loads(response.read())
    conn.close()
    assert not platform.store.trusted_certificates()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: api(platform, token, json.dumps(valid), path=TRUSTED_CA_PATH), range(4)))
    assert sorted(status for status, _ in results) == [201, 409, 409, 409]
    assert (platform.store.trusted_dir / "external.crt").read_text() == certificate


def test_api_trusted_ca_storage_failure_is_reported(platform, monkeypatch, caplog):
    _, token = platform.api_keys.create()
    authority = platform.store.create_client_ca("local", "ed25519", trust=False)
    certificate = authority.certificate.public_bytes(serialization.Encoding.PEM).decode()

    def fail(*args):
        raise OSError("storage unavailable")

    monkeypatch.setattr(platform.store, "trust_certificate", fail)
    status, result = api(platform, token, json.dumps({"name": "external", "certificate": certificate}),
                         path=TRUSTED_CA_PATH)
    assert status == 500 and result == {"error": "Internal error"}
    assert "storage unavailable" in caplog.text
    assert token not in caplog.text and certificate not in caplog.text


def test_api_reports_failure_if_issuance_cannot_be_persisted(platform, monkeypatch, caplog):
    _, token = platform.api_keys.create()
    platform.store.create_client_ca("lab", "ed25519")
    _, public, _ = key_material()

    def fail():
        raise sqlite3.OperationalError("database unavailable")

    monkeypatch.setattr(platform.store, "_issuance_database", fail)
    status, result = api(platform, token, json.dumps({"ca": "lab", "public_key": public, "common_name": "device"}))
    assert status == 500 and result == {"error": "Internal error"}
    assert "Failed to persist client certificate issuance" in caplog.text
    assert token not in caplog.text and public not in caplog.text


def test_api_issuance_and_console_key_lifecycle(platform, caplog):
    caplog.set_level(logging.DEBUG)
    browser = Browser(platform)
    assert browser.request("GET", "/api-keys")[0] == 303
    browser.login(platform.test_password)
    csrf = browser.csrf()
    assert browser.request("POST", "/api-keys/create", {})[0] == 403
    page = browser.request("GET", "/api-keys")[1]
    assert "add trusted client CAs for all mTLS services" in page
    nonce = re.search(r'name="nonce" value="([^"]+)"', page).group(1)
    form = {"csrf": csrf, "nonce": nonce}
    status, page, _ = browser.request("POST", "/api-keys/create", form)
    assert status == 200 and "can be viewed again" in page
    match = re.search(r'<input type="password" value="([A-Za-z0-9_-]{43})" readonly data-api-key', page)
    assert match
    assert browser.request("POST", "/api-keys/create", form)[0] == 409
    token = match.group(1)
    identifier = platform.api_keys.list()[0][0]
    assert f'<input type="password" value="{token}" readonly data-api-key' in browser.request("GET", "/api-keys")[1]
    status, anonymous_page, location = Browser(platform).request("GET", "/api-keys")
    assert (status, location) == (303, "/login")
    assert token not in anonymous_page
    assert yaml.safe_load(platform.config_path.read_text(encoding="utf-8"))["api_keys"][0]["secret"] == token
    restored = DemoPlatform(platform.config_path)
    assert restored.api_keys.list() == platform.api_keys.list()
    assert restored.api_keys.details()[0][-1] == token
    assert restored.api_keys.valid(token)
    platform.store.create_client_ca("lab", "ecdsa-secp256r1")
    key, public, csr = key_material()
    ca = platform.store.client_ca("lab").certificate
    for data in ({"ca": "lab", "csr": csr}, {"ca": "lab", "public_key": public, "common_name": "device"}):
        status, result = api(platform, token, json.dumps(data))
        assert status == 200 and set(result) == {"certificate"}
        certificate = x509.load_pem_x509_certificate(result["certificate"].encode())
        assert any(
            record.levelno == logging.INFO
            and record.getMessage() == (
                f"Issued client certificate: CA='lab' subject='CN=device' serial={certificate.serial_number:x}"
            )
            for record in caplog.records
        )
        assert certificate.issuer == ca.subject
        certificate.verify_directly_issued_by(ca)
        assert certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "device"
        assert certificate.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == (
            key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        )
        assert ExtendedKeyUsageOID.CLIENT_AUTH in certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    status, page, _ = browser.request("GET", "/client-certificates")
    assert status == 200
    assert page.count("<td>CN=device</td>") == 2
    assert f"<code>{certificate.serial_number:x}</code>" in page
    assert csr not in page and public not in page and token not in page
    assert browser.request("POST", "/api-keys/revoke", {"csrf": csrf, "id": identifier})[0] == 303
    assert api(platform, token, "{}")[0] == 401
    assert DemoPlatform(platform.config_path).api_keys.list() == []
    browser.request("GET", "/api-keys?value=" + token)
    assert token not in caplog.text
    assert csr not in caplog.text and public not in caplog.text


def test_web_edits_key_metadata_without_changing_secret(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    csrf = browser.csrf()
    identifier, token = platform.api_keys.create()
    before = load_settings(platform.config_path).api_keys[0].copy()
    assert "name" not in before and "description" not in before
    fields = {"id": identifier, "description": 'Bâtiment "A" & étage'}
    assert browser.request("POST", "/api-keys/edit", fields)[0] == 403
    assert browser.request("POST", "/api-keys/edit", {"csrf": csrf, **fields})[0] == 303
    page = browser.request("GET", "/api-keys")[1]
    assert 'name="name"' not in page
    assert "<th>Description</th>" in page and "Bâtiment &quot;A&quot; &amp; étage" in page
    assert f'<input type="password" value="{token}" readonly data-api-key' in page
    restored = DemoPlatform(platform.config_path)
    after = restored.settings.api_keys[0]
    assert after == {**before, "description": fields["description"]}
    assert restored.api_keys.valid(token)
    assert yaml.safe_load(platform.config_path.read_text(encoding="utf-8"))["api_keys"][0]["secret"] == token
    platform.store.create_client_ca("lab", "ed25519")
    _, public, _ = key_material()
    assert api(platform, token, json.dumps({"ca": "lab", "public_key": public, "common_name": "client"}))[0] == 200
    assert browser.request("POST", "/api-keys/edit", {
        "csrf": csrf, "id": "missing", "name": "x", "description": ""
    })[0] == 404
    assert browser.request("POST", "/api-keys/revoke", {"csrf": csrf, "id": identifier})[0] == 303
    assert not DemoPlatform(platform.config_path).api_keys.valid(token)


def test_web_description_edit_preserves_existing_key_name(platform):
    browser = Browser(platform)
    browser.login(platform.test_password)
    identifier, token = platform.api_keys.create()
    assert platform.api_keys.edit(identifier, "existing name", "original")
    page = browser.request("GET", "/api-keys")[1]
    assert 'name="name"' not in page and "existing name" not in page
    assert browser.request("POST", "/api-keys/edit", {
        "csrf": browser.csrf(), "id": identifier, "description": "updated"
    })[0] == 303
    restored = DemoPlatform(platform.config_path)
    assert restored.settings.api_keys[0]["name"] == "existing name"
    assert restored.settings.api_keys[0]["description"] == "updated"
    assert restored.api_keys.valid(token)


def test_invalid_metadata_and_failed_write_do_not_change_key(platform, monkeypatch):
    import mtls_demo_helper.config.settings as settings_module

    identifier, token = platform.api_keys.create()
    browser = Browser(platform)
    browser.login(platform.test_password)
    csrf = browser.csrf()
    before = platform.config_path.read_bytes()
    for description in ("x" * 513, "bad\x00"):
        status, _, location = browser.request("POST", "/api-keys/edit", {
            "csrf": csrf, "id": identifier, "description": description
        })
        assert status == 303 and location.startswith("/api-keys?err=")
    assert platform.config_path.read_bytes() == before

    def fail(*args):
        raise OSError("write failed")

    monkeypatch.setattr(settings_module.os, "replace", fail)
    with pytest.raises(OSError):
        platform.api_keys.edit(identifier, "new", "description")
    assert platform.config_path.read_bytes() == before
    assert platform.api_keys.details() == [(identifier, platform.settings.api_keys[0]["created"], "", "", token)]
    assert platform.api_keys.valid(token)


def test_concurrent_metadata_edits_preserve_all_credentials(platform):
    keys = [platform.api_keys.create() for _ in range(8)]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(
            lambda pair: platform.api_keys.edit(pair[1][0], f"key-{pair[0]}", f"description-{pair[0]}"),
            enumerate(keys),
        ))
    assert all(results)
    restored = DemoPlatform(platform.config_path)
    for index, (identifier, token) in enumerate(keys):
        entry = next(entry for entry in restored.settings.api_keys if entry["id"] == identifier)
        assert entry["name"] == f"key-{index}" and entry["description"] == f"description-{index}"
        assert restored.api_keys.valid(token)


def test_api_validation(platform):
    _, token = platform.api_keys.create()
    platform.store.create_client_ca("lab", "ed25519")
    _, public, csr = key_material()
    der = bytearray(base64.b64decode("".join(csr.splitlines()[1:-1])))
    der[-1] ^= 1
    bad_csr = "-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(der).decode() + "-----END CERTIFICATE REQUEST-----\n"
    valid = {"ca": "lab", "public_key": public, "common_name": "device"}
    assert api(platform, None, "{}")[0] == 401
    assert api(platform, "wrong", "{}")[0] == 401
    assert api(platform, token, method="GET")[0] == 405
    assert api(platform, token, method="GET", path="/api/nope")[0] == 404
    assert api(platform, token, "{}", content_type="text/plain")[0] == 415
    for body in (
        "{", '[]', '{"ca":"lab","ca":"lab","csr":"x"}',
        json.dumps({"ca": "lab", "csr": csr, "public_key": public, "common_name": "device"}),
        json.dumps({"ca": "lab", "public_key": public}),
        json.dumps({**valid, "common_name": "\u0000"}),
        json.dumps({**valid, "public_key": public + public}),
        json.dumps({"ca": "../lab", "csr": csr}),
        json.dumps({"ca": "lab", "csr": "bad"}),
        json.dumps({"ca": "lab", "csr": bad_csr}),
        json.dumps({"ca": "lab", "csr": csr, "unexpected": True}),
    ):
        assert api(platform, token, body)[0] == 400
    assert api(platform, token, json.dumps({**valid, "ca": "missing"}))[0] == 404
    browser = Browser(platform)
    conn = http.client.HTTPSConnection("127.0.0.1", platform.settings.console.port, context=browser.context, timeout=30)
    conn.putrequest("POST", "/api/v1/certificates")
    conn.putheader("Authorization", "Bearer " + token)
    conn.putheader("Content-Type", "application/json")
    conn.putheader("Content-Length", str(256 * 1024 + 1))
    conn.endheaders()
    response = conn.getresponse()
    assert response.status == 413 and "error" in json.loads(response.read())
    conn.close()


def test_key_store_concurrent_updates(platform):
    store = platform.api_keys
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        created = list(pool.map(lambda _: store.create(), range(32)))
    assert len({identifier for identifier, _ in created}) == 32
    assert len({token for _, token in created}) == 32
    assert len(store.list()) == 32
    data = yaml.safe_load(platform.config_path.read_text(encoding="utf-8"))
    assert {entry["secret"] for entry in data["api_keys"]} == {token for _, token in created}
    assert all(set(entry) == {"id", "secret", "created"} for entry in data["api_keys"])
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        assert all(pool.map(lambda pair: store.revoke(pair[0]), created))
    assert store.list() == []
    assert load_settings(platform.config_path).api_keys == []


def test_keys_and_services_concurrent_persistence(platform):
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(platform.api_keys.create) for _ in range(12)]
        futures += [
            pool.submit(platform.add_service, ServiceSpec(
                name=f"service-{i}", type="tcp-echo", port=free_port(), profile="ed25519"
            ), start=False)
            for i in range(8)
        ]
        results = [future.result() for future in futures]
    restored = DemoPlatform(platform.config_path)
    assert len(restored.settings.services) == 8
    assert len(restored.api_keys.list()) == 12
    assert all(restored.api_keys.valid(token) for _, token in results[:12])
    platform.remove_service("service-0")
    assert len(load_settings(platform.config_path).api_keys) == 12
    assert platform.api_keys.revoke(results[0][0])
    assert len(load_settings(platform.config_path).services) == 7


def test_write_failure_rolls_back_memory_and_yaml(platform, monkeypatch):
    import mtls_demo_helper.config.settings as settings_module

    identifier, token = platform.api_keys.create()
    original = platform.config_path.read_bytes()

    def fail(*args):
        raise OSError("write failed")

    monkeypatch.setattr(settings_module.os, "replace", fail)
    with pytest.raises(OSError):
        platform.api_keys.create()
    with pytest.raises(OSError):
        platform.api_keys.revoke(identifier)
    with pytest.raises(OSError):
        platform.add_service(ServiceSpec(
            name="not-saved", type="tcp-echo", port=free_port(), profile="ed25519"
        ), start=False)
    assert platform.config_path.read_bytes() == original
    assert platform.api_keys.valid(token)
    assert len(platform.api_keys.list()) == 1
    assert not platform.settings.services
    assert not list(platform.config_path.parent.glob(platform.config_path.name + ".*.tmp"))


def test_stale_platform_cannot_overwrite_new_keys(platform):
    other = DemoPlatform(platform.config_path)
    _, token = platform.api_keys.create()
    with pytest.raises(ConfigError, match="changed externally"):
        other.api_keys.create()
    assert other.api_keys.list() == []
    assert DemoPlatform(platform.config_path).api_keys.valid(token)


def test_service_lifecycle_write_failure_restores_runtime(platform, monkeypatch):
    import mtls_demo_helper.config.settings as settings_module

    spec = ServiceSpec(name="svc", type="tcp-echo", port=free_port(), profile="ed25519", enabled=False)
    platform.add_service(spec, start=False)
    calls = []
    monkeypatch.setattr(platform.manager, "start", lambda value: calls.append("start"))
    monkeypatch.setattr(platform.manager, "stop", lambda value: calls.append("stop"))

    def fail(*args):
        raise OSError("write failed")

    monkeypatch.setattr(settings_module.os, "replace", fail)
    with pytest.raises(OSError):
        platform.start_service("svc")
    assert calls == ["start", "stop"] and not spec.enabled
    calls.clear()
    spec.enabled = True
    with pytest.raises(OSError):
        platform.stop_service("svc")
    assert calls == ["stop", "start"] and spec.enabled


def test_stale_platform_rejects_revoked_key(platform):
    identifier, token = platform.api_keys.create()
    other = DemoPlatform(platform.config_path)
    assert other.api_keys.valid(token)
    assert platform.api_keys.revoke(identifier)
    assert not other.api_keys.valid(token)


def test_legacy_sqlite_hashes_are_not_migrated_or_accepted(platform):
    legacy = platform.store.data_dir / "api-keys.sqlite3"
    legacy.parent.mkdir(exist_ok=True)
    token = "x" * 43
    with sqlite3.connect(legacy) as db:
        db.execute("CREATE TABLE api_keys (id TEXT, digest TEXT, created TEXT)")
        db.execute("INSERT INTO api_keys VALUES (?, ?, ?)", ("a" * 32, "b" * 64, "2026-01-01 00:00:00"))
    data = yaml.safe_load(platform.config_path.read_text(encoding="utf-8"))
    data.pop("api_keys", None)
    data["custom_setting"] = {"keep": True}
    platform.config_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    restored = DemoPlatform(platform.config_path)
    persisted = yaml.safe_load(platform.config_path.read_text(encoding="utf-8"))
    assert restored.api_keys.list() == []
    assert not restored.api_keys.valid(token)
    assert "api_keys" not in persisted
    assert persisted["custom_setting"] == {"keep": True}


def test_hash_only_entry_cannot_authenticate(platform):
    token = "x" * 43
    platform.settings.api_keys = [{"id": "a" * 32, "secret": token, "created": "date"}]
    assert platform.api_keys.valid(token)
    assert not platform.api_keys.valid(token + "\ud800")
    platform.settings.api_keys = [{"id": "a" * 32, "digest": "b" * 64, "created": "date"}]
    assert not platform.api_keys.valid(token)
    assert not platform.api_keys.valid(token + "\ud800")
    assert api(platform, token, "{}")[0] == 401


def test_existing_plaintext_key_with_digest_remains_usable(platform):
    identifier, token = platform.api_keys.create()
    platform.settings.api_keys[0]["digest"] = hashlib.sha256(token.encode("ascii")).hexdigest()
    from mtls_demo_helper.config.settings import save_settings
    save_settings(platform.config_path, platform.settings)
    restored = DemoPlatform(platform.config_path)
    assert restored.api_keys.valid(token)
    assert restored.api_keys.edit(identifier, "existing", "")
    assert DemoPlatform(platform.config_path).api_keys.valid(token)


@pytest.mark.parametrize("entries", [
    None,
    {},
    [{"id": "a" * 32, "created": "date", "secret": "not-a-token"}],
    [{"id": "a" * 32, "created": "date"}],
    [{"id": "a" * 32, "created": "date", "digest": "b" * 64}],
    [{"id": "a" * 32, "created": "date", "secret": "x" * 43, "digest": "b" * 64}],
    [{"id": "a" * 32, "created": "date", "secret": "x" * 43}] * 2,
    [
        {"id": "a" * 32, "created": "date", "secret": "x" * 43},
        {"id": "b" * 32, "created": "date", "secret": "x" * 43},
    ],
])
def test_invalid_api_key_config_rejected(entries):
    with pytest.raises(ConfigError):
        Settings.from_dict({"api_keys": entries})


def test_issuance_serials_and_revocation_are_synchronized(platform):
    identifier, token = platform.api_keys.create()
    platform.store.create_client_ca("lab", "ed25519")
    _, public, _ = key_material()
    body = json.dumps({"ca": "lab", "public_key": public, "common_name": "device"})
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: api(platform, token, body), range(12)))
    assert all(status == 200 for status, _ in results)
    serials = {
        x509.load_pem_x509_certificate(result["certificate"].encode()).serial_number
        for _, result in results
    }
    assert len(serials) == len(results)

    started = threading.Event()
    release = threading.Event()
    original = platform.store.issue_client_certificate

    def delayed(*args, **kwargs):
        started.set()
        assert release.wait(10)
        return original(*args, **kwargs)

    platform.store.issue_client_certificate = delayed
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        issue = pool.submit(api, platform, token, body)
        try:
            assert started.wait(10)
            revoke = pool.submit(platform.api_keys.revoke, identifier)
            assert not revoke.done()
        finally:
            release.set()
        assert issue.result()[0] == 200
        assert revoke.result()
    assert api(platform, token, body)[0] == 401
