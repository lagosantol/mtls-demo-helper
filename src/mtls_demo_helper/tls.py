# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""TLS contexts and the process-wide OpenSSL policy of each profile.

The OpenSSL group policy is process-wide and read when Python first loads
ssl, so ML-DSA/ML-KEM services and classical services run in separate processes
whose OPENSSL_CONF is set by the service manager before they start.
"""

from __future__ import annotations

import os
import ssl
from collections.abc import Iterable
from pathlib import Path

from mtls_demo_helper.profiles import BOTH_TLS, Profile

PACKAGE_DIR = Path(__file__).resolve().parent
CLASSICAL_CONFIG = PACKAGE_DIR / "openssl-classical.cnf"
PQC_CONFIG = PACKAGE_DIR / "openssl-pqc.cnf"

_VERSIONS = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}


def openssl_config_for(profile: Profile) -> Path:
    return PQC_CONFIG if profile.is_pqc else CLASSICAL_CONFIG


def check_policy(profile: Profile) -> None:
    """Fail closed when this process was not started with the profile's OpenSSL policy."""
    expected = openssl_config_for(profile)
    actual = os.environ.get("OPENSSL_CONF")
    if actual is None or Path(actual).resolve() != expected.resolve():
        raise RuntimeError(
            f"{profile.label} requires OPENSSL_CONF={expected} (found {actual or 'unset'}); "
            "start the service through the service manager"
        )


def _pin_version(context: ssl.SSLContext, tls_version: str) -> None:
    if tls_version == BOTH_TLS:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        return
    version = _VERSIONS[tls_version]
    context.minimum_version = version
    context.maximum_version = version


def create_server_context(
    certificate: Path, key: Path, trusted_cas: Iterable[Path], tls_version: str
) -> ssl.SSLContext:
    """Create a mutual-TLS server context; clients must present a trusted certificate.

    With no trusted CA every client is rejected: the context fails closed.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _pin_version(context, tls_version)
    context.load_cert_chain(str(certificate), str(key))
    context.verify_mode = ssl.CERT_REQUIRED
    for path in trusted_cas:
        context.load_verify_locations(cafile=str(path))
    return context


def create_tls_only_server_context(certificate: Path, key: Path, tls_version: str) -> ssl.SSLContext:
    """Create a server-authenticated TLS context without client certificates."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    _pin_version(context, tls_version)
    context.load_cert_chain(str(certificate), str(key))
    return context


def create_client_context(
    ca_certificate: Path, certificate: Path, key: Path, tls_version: str
) -> ssl.SSLContext:
    """Create a client context trusting one server CA and presenting a client certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    _pin_version(context, tls_version)
    context.load_verify_locations(cafile=str(ca_certificate))
    context.load_cert_chain(str(certificate), str(key))
    return context
