# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Key generation, serialization and signing helpers for every profile."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa

from mtls_demo_helper.profiles import Algorithm, Profile

LOGGER = logging.getLogger(__name__)

PrivateKey = Union[
    rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey,
    mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey,
]
PublicKey = Union[
    rsa.RSAPublicKey, ec.EllipticCurvePublicKey, ed25519.Ed25519PublicKey,
    mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey,
]

_MLDSA_PRIVATE_KEYS = {
    "44": mldsa.MLDSA44PrivateKey,
    "65": mldsa.MLDSA65PrivateKey,
    "87": mldsa.MLDSA87PrivateKey,
}
_MLDSA_KEY_TYPES = {
    "44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
    "65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
    "87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
}

_CURVES = {
    "secp256r1": ec.SECP256R1,
    "secp384r1": ec.SECP384R1,
    "secp521r1": ec.SECP521R1,
    "secp256k1": ec.SECP256K1,
}


def generate_key(profile: Profile) -> PrivateKey:
    match profile.algorithm:
        case Algorithm.RSA:
            return rsa.generate_private_key(public_exponent=65537, key_size=int(profile.parameter))
        case Algorithm.ECDSA:
            return ec.generate_private_key(_CURVES[profile.parameter]())
        case Algorithm.EDDSA:
            return ed25519.Ed25519PrivateKey.generate()
        case Algorithm.MLDSA:
            return _MLDSA_PRIVATE_KEYS[profile.parameter].generate()
    raise ValueError(f"Unsupported profile {profile.id}")


def key_matches_profile(key: PrivateKey | PublicKey, profile: Profile) -> bool:
    """Return whether a key has exactly the algorithm and size of a profile."""
    match profile.algorithm:
        case Algorithm.RSA:
            return isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)) and key.key_size == int(profile.parameter)
        case Algorithm.ECDSA:
            return (
                isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey))
                and key.curve.name == profile.parameter
            )
        case Algorithm.EDDSA:
            return isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey))
        case Algorithm.MLDSA:
            return isinstance(key, _MLDSA_KEY_TYPES[profile.parameter])
    return False


def signature_hash(key: PrivateKey | PublicKey) -> hashes.HashAlgorithm | None:
    """Return the digest for X.509 signing; EdDSA and ML-DSA sign without one."""
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey,
                        mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey,
                        mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey,
                        mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey)):
        return None
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)) and key.curve.name == "secp384r1":
        return hashes.SHA384()
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)) and key.curve.name == "secp521r1":
        return hashes.SHA512()
    return hashes.SHA256()


def private_key_pem(key: PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def write_private_key(path: Path, key: PrivateKey) -> None:
    """Write a PKCS#8 PEM key readable only by the current user where supported."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(mode=0o600)
    try:
        path.chmod(0o600)
    except OSError:
        LOGGER.debug("Could not restrict permissions for %s", path)
    path.write_bytes(private_key_pem(key))


def load_private_key(path: Path) -> PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(
        key,
        (
            rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, ed25519.Ed25519PrivateKey,
            mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey,
        ),
    ):
        raise ValueError(f"Unsupported private key type in {path}")
    return key


def public_key_der(key: PrivateKey | PublicKey) -> bytes:
    public = key.public_key() if hasattr(key, "public_key") else key
    return public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
