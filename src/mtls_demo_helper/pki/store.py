# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""On-disk store of server CAs, client CAs and the trusted client CA list."""

from __future__ import annotations

import ipaddress
import logging
import re
import sqlite3
from contextlib import closing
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

LOGGER = logging.getLogger(__name__)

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


@dataclass(frozen=True)
class CertificateIssuance:
    id: int
    issued_at: datetime
    ca_name: str
    subject: str
    serial: int


@dataclass(frozen=True)
class CertificateIssuancePage:
    entries: list[CertificateIssuance]
    page: int
    pages: int
    total: int


def client_ca_common_name(profile: Profile | str) -> str:
    return f"TestClientCA-{get_profile(profile).id}"


class PKIStore:
    """Owns every certificate and private key below one data directory."""

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)

    def _issuance_database(self) -> sqlite3.Connection:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.data_dir / "client-certificates.sqlite3")
        try:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS issuances ("
                "id INTEGER PRIMARY KEY, issued_at TEXT NOT NULL, ca_name TEXT NOT NULL, "
                "subject TEXT NOT NULL, serial TEXT NOT NULL, certificate BLOB NOT NULL)"
            )
        except sqlite3.Error:
            connection.close()
            raise
        return connection

    def issuance_history(self) -> list[CertificateIssuance]:
        """Return all recorded client certificate issuances, newest first."""
        with closing(self._issuance_database()) as connection:
            rows = connection.execute(
                "SELECT id, issued_at, ca_name, subject, serial FROM issuances "
                "ORDER BY issued_at DESC, id DESC"
            ).fetchall()
        return [
            CertificateIssuance(row[0], datetime.fromisoformat(row[1]), row[2], row[3], int(row[4], 16))
            for row in rows
        ]

    def search_issuance_history(self, query: str, page: int, page_size: int) -> CertificateIssuancePage:
        """Search issuance metadata and return a date-sorted page from one database snapshot."""
        if page < 1 or page_size < 1:
            raise ValueError("Page and page size must be positive")
        where = (
            "WHERE instr(casefold(ca_name), ?) > 0 OR instr(casefold(subject), ?) > 0 "
            "OR instr(casefold(serial), ?) > 0 OR instr(casefold(issued_at), ?) > 0"
        )
        term = query.casefold()
        params = (term, term, term, term)
        with closing(self._issuance_database()) as connection:
            connection.create_function("casefold", 1, str.casefold, deterministic=True)
            connection.execute("BEGIN")
            total = connection.execute(f"SELECT COUNT(*) FROM issuances {where}", params).fetchone()[0]
            pages = max(1, (total + page_size - 1) // page_size)
            page = min(page, pages)
            rows = connection.execute(
                f"SELECT id, issued_at, ca_name, subject, serial FROM issuances {where} "
                "ORDER BY issued_at DESC, id DESC LIMIT ? OFFSET ?",
                (*params, page_size, (page - 1) * page_size),
            ).fetchall()
        entries = [
            CertificateIssuance(row[0], datetime.fromisoformat(row[1]), row[2], row[3], int(row[4], 16))
            for row in rows
        ]
        return CertificateIssuancePage(entries, page, pages, total)

    def issued_client_certificate(self, issuance_id: int) -> bytes:
        """Return the certificate recorded for an issuance."""
        with closing(self._issuance_database()) as connection:
            row = connection.execute("SELECT certificate FROM issuances WHERE id = ?", (issuance_id,)).fetchone()
        if row is None:
            raise KeyError(issuance_id)
        return row[0]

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
                LOGGER.info("Creating client CA: %s", profile.id)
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
        pem = certificate_pem(certificate)
        issued_at = datetime.now(timezone.utc)
        subject = certificate.subject.rfc4514_string()
        serial = certificate.serial_number
        try:
            with closing(self._issuance_database()) as connection, connection:
                connection.execute(
                    "INSERT INTO issuances (issued_at, ca_name, subject, serial, certificate) VALUES (?, ?, ?, ?, ?)",
                    (issued_at.isoformat(timespec="microseconds"), ca_name, subject, f"{serial:x}", pem),
                )
        except (sqlite3.Error, OSError):
            LOGGER.exception("Failed to persist client certificate issuance")
            raise
        LOGGER.info(
            "Issued client certificate: CA=%r subject=%r serial=%x",
            ca_name, subject, serial,
        )
        return pem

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
