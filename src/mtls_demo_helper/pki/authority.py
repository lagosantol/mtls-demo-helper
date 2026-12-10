# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""A certificate authority that signs server and client certificates."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from mtls_demo_helper.pki.keys import (
    PrivateKey,
    PublicKey,
    generate_key,
    key_matches_profile,
    load_private_key,
    public_key_der,
    signature_hash,
    write_private_key,
)
from mtls_demo_helper.profiles import PROFILES, Profile, get_profile

CA_VALIDITY = timedelta(days=3650)
LEAF_VALIDITY = timedelta(days=1825)
MAX_CN_LENGTH = 64


def _name(common_name: str) -> x509.Name:
    common_name = common_name.strip()
    if not common_name or len(common_name) > MAX_CN_LENGTH or any(ord(c) < 32 for c in common_name):
        raise ValueError(f"Common name must be 1-{MAX_CN_LENGTH} printable characters")
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _san_entries(names: list[str]) -> list[x509.GeneralName]:
    entries: list[x509.GeneralName] = []
    for name in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            entries.append(x509.DNSName(name))
    return entries


def fingerprint_sha256(certificate: x509.Certificate) -> str:
    digest = certificate.fingerprint(hashes.SHA256()).hex().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def certificate_pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


def profile_of_key(key: PrivateKey | PublicKey) -> Profile:
    for profile in PROFILES.values():
        if key_matches_profile(key, profile):
            return profile
    raise ValueError("Unsupported key type or size")


@dataclass(frozen=True)
class CertificateAuthority:
    """A CA certificate with its private key."""

    certificate: x509.Certificate
    key: PrivateKey

    @property
    def profile(self) -> Profile:
        return profile_of_key(self.key)

    @property
    def common_name(self) -> str:
        return self.certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

    @classmethod
    def create(cls, common_name: str, profile: Profile | str) -> "CertificateAuthority":
        profile = get_profile(profile)
        key = generate_key(profile)
        now = datetime.now(timezone.utc)
        subject = _name(common_name)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + CA_VALIDITY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=True,
                    crl_sign=True, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, signature_hash(key))
        )
        return cls(certificate, key)

    @classmethod
    def load(cls, certificate_path: Path, key_path: Path) -> "CertificateAuthority":
        certificate = x509.load_pem_x509_certificate(certificate_path.read_bytes())
        key = load_private_key(key_path)
        if public_key_der(certificate.public_key()) != public_key_der(key):
            raise ValueError(f"Private key {key_path} does not match certificate {certificate_path}")
        return cls(certificate, key)

    def save(self, certificate_path: Path, key_path: Path) -> None:
        certificate_path.parent.mkdir(parents=True, exist_ok=True)
        write_private_key(key_path, self.key)
        certificate_path.write_bytes(certificate_pem(self.certificate))

    def _builder(self, subject: x509.Name, public_key: PublicKey) -> x509.CertificateBuilder:
        now = datetime.now(timezone.utc)
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.certificate.subject)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + LEAF_VALIDITY)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.certificate.public_key()),
                critical=False,
            )
        )

    def _sign(self, builder: x509.CertificateBuilder) -> x509.Certificate:
        return builder.sign(self.key, signature_hash(self.key))

    def issue_server_certificate(
        self, common_name: str, names: list[str], public_key: PublicKey
    ) -> x509.Certificate:
        """Issue a TLS server certificate valid for the given DNS names and IP addresses."""
        if not names:
            raise ValueError("A server certificate needs at least one DNS name or IP address")
        builder = (
            self._builder(_name(common_name), public_key)
            .add_extension(x509.SubjectAlternativeName(_san_entries(names)), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=isinstance(public_key, rsa.RSAPublicKey),
                    data_encipherment=False, key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
        )
        return self._sign(builder)

    def issue_client_certificate(
        self,
        *,
        csr: x509.CertificateSigningRequest | None = None,
        public_key: PublicKey | None = None,
        common_name: str | None = None,
    ) -> x509.Certificate:
        """Issue a client certificate from a CSR, or from a bare public key plus a CN.

        A CSR proves possession of the private key; a bare public key does not.
        An explicit common name overrides the CSR subject.
        """
        if (csr is None) == (public_key is None):
            raise ValueError("Provide exactly one of a CSR or a public key")
        if csr is not None:
            if not csr.is_signature_valid:
                raise ValueError("The CSR signature is invalid")
            public_key = csr.public_key()
            if common_name is None:
                values = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                if not values:
                    raise ValueError("The CSR has no common name; specify one")
                common_name = str(values[0].value)
        elif not common_name:
            raise ValueError("A common name is required when issuing from a public key")
        assert public_key is not None and common_name is not None
        profile_of_key(public_key)  # rejects unsupported key types and sizes
        builder = (
            self._builder(_name(common_name), public_key)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False, key_encipherment=False,
                    data_encipherment=False, key_agreement=False, key_cert_sign=False,
                    crl_sign=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
        )
        return self._sign(builder)


def load_public_key(pem: bytes) -> PublicKey:
    """Load a PEM public key (SubjectPublicKeyInfo) of a supported type."""
    key = serialization.load_pem_public_key(pem)
    profile_of_key(key)
    return key  # type: ignore[return-value]
