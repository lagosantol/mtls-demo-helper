# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""On-disk store of server CAs, client CAs and the trusted client CA list."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from mtls_demo_helper.pki.authority import (
    CertificateAuthority,
    certificate_pem,
    load_public_key,
    profile_of_key,
)
from mtls_demo_helper.pki.keys import generate_key, load_private_key, public_key_der, write_private_key
from mtls_demo_helper.profiles import PROFILES, Profile, get_profile

NAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_PEM_BYTES = 1024 * 1024
RENEW_BEFORE = timedelta(days=30)


def validate_name(name: str) -> str:
    """Names become file names, so only a conservative character set is accepted."""
    if not NAME_PATTERN.fullmatch(name):
        raise ValueError(
            "Name must be 1-64 characters: letters, digits, '.', '_' or '-', starting with a letter or digit"
        )
    return name


@dataclass(frozen=True)
class ServerIdentity:
    profile: Profile
    ca_certificate: Path
    certificate: Path
    key: Path


def client_ca_common_name(profile: Profile | str) -> str:
    return f"TestClientCA-{get_profile(profile).id}"


class PKIStore:
    """Owns every certificate and private key below one data directory."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)

    @property
    def trusted_dir(self) -> Path:
        return self.data_dir / "trusted"

    def _server_dir(self, profile: Profile) -> Path:
        return self.data_dir / "server-ca" / profile.id

    def _client_dir(self, name: str) -> Path:
        return self.data_dir / "client-ca" / validate_name(name)

    # Server CAs and certificates

    def server_ca(self, profile: Profile | str) -> CertificateAuthority:
        """Return the server CA of a profile, creating it on first use."""
        profile = get_profile(profile)
        directory = self._server_dir(profile)
        certificate_path, key_path = directory / "ca.crt", directory / "ca.key"
        if certificate_path.exists() != key_path.exists():
            raise FileNotFoundError(f"Incomplete CA files in {directory}; restore or remove both")
        if certificate_path.exists():
            authority = CertificateAuthority.load(certificate_path, key_path)
            if authority.profile != profile:
                raise ValueError(f"CA in {directory} does not use profile {profile.label}")
            return authority
        authority = CertificateAuthority.create(f"mtls-demo-helper Server CA ({profile.label})", profile)
        authority.save(certificate_path, key_path)
        return authority

    def server_ca_pem(self, profile: Profile | str) -> bytes:
        return certificate_pem(self.server_ca(profile).certificate)

    def ensure_server_identity(self, profile: Profile | str, names: list[str]) -> ServerIdentity:
        """Create or renew the server certificate so it covers exactly the configured names."""
        profile = get_profile(profile)
        authority = self.server_ca(profile)
        directory = self._server_dir(profile)
        certificate_path, key_path = directory / "server.crt", directory / "server.key"
        if certificate_path.exists() and key_path.exists():
            if self._server_certificate_current(certificate_path, key_path, authority, names):
                return ServerIdentity(profile, directory / "ca.crt", certificate_path, key_path)
        key = generate_key(profile)
        certificate = authority.issue_server_certificate(
            f"mtls-demo-helper server ({profile.label})", names, key.public_key()
        )
        write_private_key(key_path, key)
        certificate_path.write_bytes(certificate_pem(certificate))
        return ServerIdentity(profile, directory / "ca.crt", certificate_path, key_path)

    @staticmethod
    def _server_certificate_current(
        certificate_path: Path, key_path: Path, authority: CertificateAuthority, names: list[str]
    ) -> bool:
        try:
            certificate = x509.load_pem_x509_certificate(certificate_path.read_bytes())
            key = load_private_key(key_path)
            san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except (ValueError, x509.ExtensionNotFound):
            return False
        current = {str(value) for value in san.get_values_for_type(x509.DNSName)}
        current |= {str(value) for value in san.get_values_for_type(x509.IPAddress)}
        wanted = {str(_normalized(name)) for name in names}
        return (
            public_key_der(certificate.public_key()) == public_key_der(key)
            and certificate.issuer == authority.certificate.subject
            and current == wanted
            and certificate.not_valid_after_utc - datetime.now(timezone.utc) > RENEW_BEFORE
        )

    # Client CAs

    def list_client_cas(self) -> list[str]:
        base = self.data_dir / "client-ca"
        return sorted(p.name for p in base.iterdir() if (p / "ca.crt").exists()) if base.is_dir() else []

    def create_client_ca(
        self, name: str, profile: Profile | str, *, trust: bool = True, common_name: str | None = None
    ) -> CertificateAuthority:
        """Create a client CA with its private key; by default also trust it."""
        directory = self._client_dir(name)
        if (directory / "ca.crt").exists():
            raise FileExistsError(f"Client CA {name!r} already exists")
        profile = get_profile(profile)
        authority = CertificateAuthority.create(common_name or client_ca_common_name(profile), profile)
        authority.save(directory / "ca.crt", directory / "ca.key")
        if trust:
            self.trust_certificate(name, certificate_pem(authority.certificate))
        return authority

    def ensure_default_client_cas(self) -> list[str]:
        """Create one trusted client CA per profile, named like its CN; return the new ones."""
        created = []
        for profile in PROFILES.values():
            name = client_ca_common_name(profile)
            if not (self._client_dir(name) / "ca.crt").exists():
                self.create_client_ca(name, profile)
                created.append(name)
        return created

    def client_ca(self, name: str) -> CertificateAuthority:
        directory = self._client_dir(name)
        if not (directory / "ca.crt").exists():
            raise KeyError(f"Unknown client CA {name!r}")
        return CertificateAuthority.load(directory / "ca.crt", directory / "ca.key")

    def issue_client_certificate(
        self,
        ca_name: str,
        *,
        csr_pem: bytes | None = None,
        public_key_pem: bytes | None = None,
        common_name: str | None = None,
    ) -> bytes:
        """Sign a client certificate from a CSR, or from a public key plus a CN."""
        if (csr_pem is None) == (public_key_pem is None):
            raise ValueError("Provide exactly one of a CSR or a public key")
        for blob in (csr_pem, public_key_pem):
            if blob is not None and len(blob) > MAX_PEM_BYTES:
                raise ValueError("PEM input is too large")
        authority = self.client_ca(ca_name)
        if csr_pem is not None:
            certificate = authority.issue_client_certificate(
                csr=x509.load_pem_x509_csr(csr_pem), common_name=common_name
            )
        else:
            certificate = authority.issue_client_certificate(
                public_key=load_public_key(public_key_pem or b""), common_name=common_name
            )
        return certificate_pem(certificate)

    # Trusted client CAs: one global list, shared by every mTLS service

    def trust_certificate(self, name: str, pem: bytes) -> Path:
        """Trust a client CA certificate, which must be a single CA in PEM format."""
        validate_name(name)
        if len(pem) > MAX_PEM_BYTES:
            raise ValueError("PEM input is too large")
        if pem.count(b"-----BEGIN CERTIFICATE-----") != 1:
            raise ValueError("Upload exactly one PEM certificate")
        certificate = x509.load_pem_x509_certificate(pem)
        try:
            is_ca = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except x509.ExtensionNotFound:
            is_ca = False
        if not is_ca:
            raise ValueError("The certificate is not a CA (basic constraint CA=true is required)")
        profile_of_key(certificate.public_key())
        path = self.trusted_dir / f"{name}.crt"
        if path.exists():
            raise FileExistsError(f"A trusted CA named {name!r} already exists")
        self.trusted_dir.mkdir(parents=True, exist_ok=True)
        path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        return path

    def untrust(self, name: str) -> None:
        path = self.trusted_dir / f"{validate_name(name)}.crt"
        if not path.exists():
            raise KeyError(f"Unknown trusted CA {name!r}")
        path.unlink()

    def trusted_certificates(self) -> list[Path]:
        return sorted(self.trusted_dir.glob("*.crt")) if self.trusted_dir.is_dir() else []


def _normalized(name: str) -> object:
    try:
        return ipaddress.ip_address(name)
    except ValueError:
        return name
