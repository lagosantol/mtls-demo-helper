# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mtls_demo_helper.app import DemoPlatform
from mtls_demo_helper.config.settings import ServiceSpec
from mtls_demo_helper.pki.keys import generate_key, write_private_key
from mtls_demo_helper.profiles import PROFILES, get_profile
from mtls_demo_helper.tls import openssl_config_for

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from mtls_demo_helper.pki.keys import signature_hash

CLIENT = Path(__file__).with_name("echo_client.py")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def make_csr(key, common_name: str) -> bytes:
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, signature_hash(key))
    )
    return csr.public_bytes(serialization.Encoding.PEM)


class Device:
    """A client identity issued by a platform client CA."""

    def __init__(self, platform: DemoPlatform, tmp_path: Path, ca_name: str, profile_id: str, cn: str) -> None:
        profile = get_profile(profile_id)
        key = generate_key(profile)
        self.key = tmp_path / f"{cn}.key"
        self.cert = tmp_path / f"{cn}.crt"
        write_private_key(self.key, key)
        self.cert.write_bytes(platform.store.issue_client_certificate(ca_name, csr_pem=make_csr(key, cn)))
        self.profile_id = profile_id

    def run(self, platform: DemoPlatform, port: int, server_profile: str, tls: str, *, hold=False, message="hello", authenticate=True):
        profile = get_profile(server_profile)
        ca = platform.store.data_dir / "server-ca" / profile.id / "ca.crt"
        options = {
            "profile": profile.id, "ca": str(ca), "tls": tls, "port": port, "message": message, "hold": hold,
            "cert": str(self.cert) if authenticate else None, "key": str(self.key),
        }
        env = {**os.environ, "OPENSSL_CONF": str(openssl_config_for(profile))}
        process = subprocess.Popen(
            [sys.executable, str(CLIENT), json.dumps(options)], env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        if hold:
            return process
        out, err = process.communicate(timeout=60)
        assert out.strip(), err
        return json.loads(out.strip().splitlines()[0])


@pytest.fixture
def platform(tmp_path):
    instance = DemoPlatform(tmp_path / "demo.yaml")
    instance.settings.services.clear()
    instance.store.create_client_ca("lab", "ecdsa-secp256r1")
    yield instance
    instance.shutdown()


def wait_for(predicate, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


PQC_TLS = ssl.OPENSSL_VERSION_INFO >= (3, 5)
MATRIX = [
    pytest.param(
        p, v,
        marks=pytest.mark.skipif(get_profile(p).is_pqc and not PQC_TLS, reason="ML-KEM/ML-DSA in TLS needs OpenSSL 3.5+"),
    )
    for p in PROFILES for v in get_profile(p).tls_versions
]


@pytest.mark.parametrize("profile_id,tls", MATRIX)
def test_echo_over_mtls(platform, tmp_path, profile_id, tls):
    port = free_port()
    platform.add_service(ServiceSpec(name="echo", type="tcp-echo", port=port, profile=profile_id, tls_version=tls))
    device = Device(platform, tmp_path, "lab", "ecdsa-secp256r1", "device-1")
    result = device.run(platform, port, profile_id, tls)
    assert result["ok"], result
    assert result["reply"] == "hello"
    assert result["version"] == f"TLSv{tls}"
    runtime = platform.manager.runtime("echo")
    assert wait_for(lambda: any(e["event"] == "disconnect" for e in runtime.events))
    connect = next(e for e in runtime.events if e["event"] == "connect")
    assert connect["common_name"] == "device-1"
    assert any("echoed" in entry["message"] for entry in runtime.logs)


def test_client_without_certificate_is_rejected(platform, tmp_path):
    port = free_port()
    platform.add_service(ServiceSpec(name="echo", type="tcp-echo", port=port, profile="ecdsa-secp256r1", tls_version="1.3"))
    device = Device(platform, tmp_path, "lab", "ecdsa-secp256r1", "device-1")
    result = device.run(platform, port, "ecdsa-secp256r1", "1.3", authenticate=False)
    assert result.get("reply") != "hello"
    runtime = platform.manager.runtime("echo")
    assert wait_for(lambda: any(e["event"] == "denied" for e in runtime.events))
    assert not any(e["event"] == "connect" for e in runtime.events)


def test_client_from_untrusted_ca_is_rejected_until_trusted(platform, tmp_path):
    port = free_port()
    platform.add_service(ServiceSpec(name="echo", type="tcp-echo", port=port, profile="ecdsa-secp256r1", tls_version="1.3"))
    platform.store.create_client_ca("other", "rsa-2048", trust=False)
    device = Device(platform, tmp_path, "other", "rsa-2048", "outsider")
    assert device.run(platform, port, "ecdsa-secp256r1", "1.3").get("reply") != "hello"
    pem = (platform.store.data_dir / "client-ca" / "other" / "ca.crt").read_bytes()
    platform.store.trust_certificate("other", pem)
    assert device.run(platform, port, "ecdsa-secp256r1", "1.3")["ok"]
    platform.store.untrust("other")
    assert device.run(platform, port, "ecdsa-secp256r1", "1.3").get("reply") != "hello"


def test_disconnect_a_client_and_stop_the_service(platform, tmp_path):
    port = free_port()
    platform.add_service(ServiceSpec(name="echo", type="tcp-echo", port=port, profile="ecdsa-secp256r1", tls_version="1.3"))
    device = Device(platform, tmp_path, "lab", "ecdsa-secp256r1", "device-1")
    process = device.run(platform, port, "ecdsa-secp256r1", "1.3", hold=True)
    try:
        runtime = platform.manager.runtime("echo")
        assert wait_for(lambda: runtime.clients)
        client_id = next(iter(runtime.clients))
        platform.manager.disconnect("echo", client_id)
        assert wait_for(lambda: not runtime.clients)
        assert process.wait(timeout=30) == 0
    finally:
        process.kill()
    platform.stop_service("echo")
    assert runtime.status == "stopped"
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", port), timeout=2).close()


def test_port_conflict_fails_the_service(platform):
    with socket.socket() as blocker:
        blocker.bind(("0.0.0.0", 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        with pytest.raises(RuntimeError, match="Cannot listen"):
            platform.add_service(ServiceSpec(name="echo", type="tcp-echo", port=port, profile="ecdsa-secp256r1"))
    assert platform.manager.runtime("echo").status == "failed"


def test_configuration_is_persisted_and_services_reloaded(tmp_path):
    first = DemoPlatform(tmp_path / "demo.yaml")
    first.settings.services.clear()
    port = free_port()
    first.add_service(ServiceSpec(name="echo", type="tcp-echo", port=port, profile="ed25519"), start=False)
    second = DemoPlatform(tmp_path / "demo.yaml")
    assert second.generated_password is None
    assert [(s.name, s.profile) for s in second.settings.services] == [("echo", "eddsa-ed25519")]
    try:
        assert second.start_enabled_services() == {}
        assert second.manager.runtime("echo").status == "running"
    finally:
        second.shutdown()


@pytest.mark.parametrize("server_tls,client_tls", [("1.3", "1.2"), ("1.2", "1.3")])
def test_service_refuses_a_client_with_another_tls_version(platform, tmp_path, server_tls, client_tls):
    port = free_port()
    platform.add_service(ServiceSpec(name="echo", type="tcp-echo", port=port, profile="ecdsa-secp256r1", tls_version=server_tls))
    device = Device(platform, tmp_path, "lab", "ecdsa-secp256r1", "device-1")
    result = device.run(platform, port, "ecdsa-secp256r1", client_tls)
    assert result.get("reply") != "hello"
    runtime = platform.manager.runtime("echo")
    assert wait_for(lambda: any(e["event"] == "denied" for e in runtime.events))


@pytest.mark.parametrize("client_tls", ["1.2", "1.3"])
def test_default_service_accepts_both_tls_versions(platform, tmp_path, client_tls):
    port = free_port()
    spec = ServiceSpec(name="echo", type="tcp-echo", port=port, profile="ecdsa-secp256r1")
    assert spec.tls_version == "1.2-1.3"
    platform.add_service(spec)
    device = Device(platform, tmp_path, "lab", "ecdsa-secp256r1", "device-1")
    result = device.run(platform, port, "ecdsa-secp256r1", client_tls)
    assert result["reply"] == "hello" and result["version"] == f"TLSv{client_tls}"


def test_ml_dsa_only_supports_tls_13():
    for profile in ("ml-dsa-44", "ml-dsa-65", "ml-dsa-87"):
        assert ServiceSpec(name="pq", type="tcp-echo", port=9, profile=profile).tls_version == "1.3"
        with pytest.raises(ValueError):
            ServiceSpec(name="pq", type="tcp-echo", port=9, profile=profile, tls_version="1.2-1.3")


def test_service_rejects_server_identity_with_another_ml_dsa_profile(platform):
    identity = platform.store.ensure_server_identity("ml-dsa-44", ["localhost"])
    spec = ServiceSpec(name="pq", type="tcp-echo", port=free_port(), profile="ml-dsa-65")

    with pytest.raises(ValueError, match="does not match profile ml-dsa-65"):
        platform.manager.start(spec, identity=identity)
