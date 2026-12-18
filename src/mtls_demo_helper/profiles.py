# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Certificate/TLS profiles: one signature algorithm and key size per service port."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

BOTH_TLS = "1.2-1.3"


class Algorithm(str, Enum):
    RSA = "rsa"
    ECDSA = "ecdsa"
    EDDSA = "eddsa"
    MLDSA = "ml-dsa"


@dataclass(frozen=True)
class Profile:
    """A certificate signature algorithm with its key parameter."""

    id: str
    label: str
    algorithm: Algorithm
    parameter: str
    min_tls: str = "1.2"
    max_tls: str = "1.3"

    @property
    def tls_versions(self) -> tuple[str, ...]:
        if self.min_tls == "1.3":
            return ("1.3",)
        if self.max_tls == "1.2":
            return ("1.2",)
        return ("1.2", "1.3")

    @property
    def tls_modes(self) -> tuple[str, ...]:
        """Values a service may be configured with; "1.2-1.3" accepts both versions."""
        return self.tls_versions if len(self.tls_versions) == 1 else (*self.tls_versions, BOTH_TLS)

    @property
    def default_tls_version(self) -> str:
        return self.tls_modes[-1]

    @property
    def is_pqc(self) -> bool:
        return self.algorithm is Algorithm.MLDSA

    def validate_tls_version(self, version: str) -> str:
        if version not in self.tls_modes:
            allowed = ", ".join(self.tls_modes)
            raise ValueError(f"{self.label} supports TLS {allowed}, not {version}")
        return version


PROFILES: dict[str, Profile] = {
    profile.id: profile
    for profile in (
        Profile("rsa-2048", "RSA-2048", Algorithm.RSA, "2048"),
        Profile("rsa-3072", "RSA-3072", Algorithm.RSA, "3072"),
        Profile("rsa-4096", "RSA-4096", Algorithm.RSA, "4096"),
        Profile("ecdsa-secp256r1", "ECDSA-secp256r1", Algorithm.ECDSA, "secp256r1"),
        Profile("ecdsa-secp384r1", "ECDSA-secp384r1", Algorithm.ECDSA, "secp384r1"),
        Profile("ecdsa-secp521r1", "ECDSA-secp521r1", Algorithm.ECDSA, "secp521r1"),
        Profile("ecdsa-secp256k1", "ECDSA-secp256k1", Algorithm.ECDSA, "secp256k1", max_tls="1.2"),
        Profile("eddsa-ed25519", "EdDSA-Ed25519", Algorithm.EDDSA, "ed25519"),
        Profile("ml-dsa-44", "ML-DSA-44", Algorithm.MLDSA, "44", min_tls="1.3"),
        Profile("ml-dsa-65", "ML-DSA-65", Algorithm.MLDSA, "65", min_tls="1.3"),
        Profile("ml-dsa-87", "ML-DSA-87", Algorithm.MLDSA, "87", min_tls="1.3"),
    )
}

ALIASES = {
    "ed25519": "eddsa-ed25519", "ml-dsa": "ml-dsa-87",
    "mldsa44": "ml-dsa-44", "mldsa65": "ml-dsa-65", "mldsa87": "ml-dsa-87",
}


def get_profile(name: str | Profile) -> Profile:
    """Resolve a profile id (case-insensitive, with a few aliases)."""
    if isinstance(name, Profile):
        return name
    key = name.strip().lower()
    key = ALIASES.get(key, key)
    try:
        return PROFILES[key]
    except KeyError:
        raise ValueError(
            f"Unknown profile {name!r}; choose one of {', '.join(PROFILES)}"
        ) from None
