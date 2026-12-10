# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

from mtls_demo_helper.pki.authority import CertificateAuthority, fingerprint_sha256
from mtls_demo_helper.pki.keys import generate_key
from mtls_demo_helper.pki.store import PKIStore, validate_name
from mtls_demo_helper.profiles import PROFILES, get_profile

ALL_PROFILES = list(PROFILES)


def _csr(key, common_name):
    from mtls_demo_helper.pki.keys import signature_hash

    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .sign(key, signature_hash(key))
    )


def test_profile_aliases_and_tls_versions():
    assert get_profile("ED25519").id == "eddsa-ed25519"
    assert get_profile("ML-DSA").tls_versions == ("1.3",)
    assert get_profile("rsa-2048").tls_versions == ("1.2", "1.3")
    with pytest.raises(ValueError, match="TLS 1.3"):
        get_profile("ml-dsa-87").validate_tls_version("1.2")
    with pytest.raises(ValueError, match="Unknown profile"):
        get_profile("dsa-1024")


@pytest.mark.parametrize("profile_id", ALL_PROFILES)
def test_server_identity_is_signed_by_profile_ca(tmp_path, profile_id):
    store = PKIStore(tmp_path)
    identity = store.ensure_server_identity(profile_id, ["localhost", "127.0.0.1"])
    ca = x509.load_pem_x509_certificate(identity.ca_certificate.read_bytes())
    certificate = x509.load_pem_x509_certificate(identity.certificate.read_bytes())
    certificate.verify_directly_issued_by(ca)
    san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    assert [str(ip) for ip in san.get_values_for_type(x509.IPAddress)] == ["127.0.0.1"]
    assert store.server_ca(profile_id).profile.id == profile_id


def test_server_certificate_is_reused_until_names_change(tmp_path):
    store = PKIStore(tmp_path)
    first = store.ensure_server_identity("ecdsa-secp256r1", ["localhost"])
    first_bytes = first.certificate.read_bytes()
    assert store.ensure_server_identity("ecdsa-secp256r1", ["localhost"]).certificate.read_bytes() == first_bytes
    ca_before = first.ca_certificate.read_bytes()
    second = store.ensure_server_identity("ecdsa-secp256r1", ["localhost", "demo.local"])
    assert second.certificate.read_bytes() != first_bytes
    assert second.ca_certificate.read_bytes() == ca_before


@pytest.mark.parametrize("profile_id", ALL_PROFILES)
def test_client_certificate_from_csr(tmp_path, profile_id):
    store = PKIStore(tmp_path)
    store.create_client_ca("lab", profile_id)
    device_key = generate_key(get_profile(profile_id))
    pem = store.issue_client_certificate("lab", csr_pem=_csr(device_key, "device-001").public_bytes(
        serialization.Encoding.PEM))
    certificate = x509.load_pem_x509_certificate(pem)
    certificate.verify_directly_issued_by(store.client_ca("lab").certificate)
    assert certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "device-001"
    eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]


def test_client_certificate_from_public_key_requires_cn(tmp_path):
    store = PKIStore(tmp_path)
    store.create_client_ca("lab", "rsa-2048")
    public_pem = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ValueError, match="common name is required"):
        store.issue_client_certificate("lab", public_key_pem=public_pem)
    pem = store.issue_client_certificate("lab", public_key_pem=public_pem, common_name="mcu-7")
    certificate = x509.load_pem_x509_certificate(pem)
    assert certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "mcu-7"
    certificate.verify_directly_issued_by(store.client_ca("lab").certificate)


def test_csr_common_name_can_be_overridden_and_bad_csr_is_rejected(tmp_path):
    store = PKIStore(tmp_path)
    store.create_client_ca("lab", "ecdsa-secp256r1")
    key = generate_key(get_profile("ecdsa-secp256r1"))
    csr_pem = _csr(key, "original").public_bytes(serialization.Encoding.PEM)
    pem = store.issue_client_certificate("lab", csr_pem=csr_pem, common_name="renamed")
    assert x509.load_pem_x509_certificate(pem).subject.rfc4514_string() == "CN=renamed"
    with pytest.raises(ValueError):
        store.issue_client_certificate("lab", csr_pem=b"not a csr")
    with pytest.raises(ValueError, match="exactly one"):
        store.issue_client_certificate("lab", csr_pem=csr_pem, public_key_pem=csr_pem)


def test_unsupported_rsa_size_is_rejected(tmp_path):
    store = PKIStore(tmp_path)
    store.create_client_ca("lab", "rsa-2048")
    weak = rsa.generate_private_key(65537, 1024)
    public_pem = weak.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ValueError, match="Unsupported key"):
        store.issue_client_certificate("lab", public_key_pem=public_pem, common_name="weak")


def test_created_client_ca_is_trusted_and_can_be_untrusted(tmp_path):
    store = PKIStore(tmp_path)
    store.create_client_ca("lab", "rsa-2048")
    assert [p.name for p in store.trusted_certificates()] == ["lab.crt"]
    store.untrust("lab")
    assert store.trusted_certificates() == []
    with pytest.raises(FileExistsError):
        store.create_client_ca("lab", "rsa-2048")
    store.create_client_ca("private-only", "rsa-2048", trust=False)
    assert store.trusted_certificates() == []


def test_trust_upload_validation(tmp_path):
    store = PKIStore(tmp_path)
    ca = CertificateAuthority.create("External CA", "ecdsa-secp384r1")
    pem = ca.certificate.public_bytes(serialization.Encoding.PEM)
    store.trust_certificate("external", pem)
    with pytest.raises(FileExistsError):
        store.trust_certificate("external", pem)
    with pytest.raises(ValueError, match="exactly one"):
        store.trust_certificate("two", pem + pem)
    leaf = CertificateAuthority.create("x", "rsa-2048").issue_server_certificate(
        "leaf", ["localhost"], generate_key(get_profile("rsa-2048")).public_key())
    with pytest.raises(ValueError, match="not a CA"):
        store.trust_certificate("leaf", leaf.public_bytes(serialization.Encoding.PEM))
    with pytest.raises(ValueError):
        store.trust_certificate("junk", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")


@pytest.mark.parametrize("bad", ["", "../x", "a/b", "a b", ".hidden", "x" * 65, "ca\\x"])
def test_names_must_be_safe_file_names(bad):
    with pytest.raises(ValueError):
        validate_name(bad)


def test_private_keys_are_not_world_readable_on_posix(tmp_path):
    import os
    import stat

    store = PKIStore(tmp_path)
    store.ensure_server_identity("ecdsa-secp256r1", ["localhost"])
    if os.name != "nt":
        for key in tmp_path.rglob("*.key"):
            assert stat.S_IMODE(key.stat().st_mode) == 0o600


def test_fingerprint_format():
    ca = CertificateAuthority.create("fp", "ecdsa-secp256r1")
    value = fingerprint_sha256(ca.certificate)
    assert len(value.split(":")) == 32
