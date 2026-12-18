# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Platform settings stored in an editable YAML file."""

from __future__ import annotations

import os
import hashlib
import re
import secrets
import socket
import time
import unicodedata
from copy import deepcopy
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from mtls_demo_helper.config.passwords import generate_password
from mtls_demo_helper.pki.store import validate_name
from mtls_demo_helper.profiles import get_profile
from mtls_demo_helper.services.registry import REGISTRY

SERVICE_TYPES = tuple(REGISTRY)
HEADER = (
    "# mtls-demo-helper configuration. Edit while the platform is stopped; the platform\n"
    "# rewrites this file (without comments) when the configuration changes.\n"
)


class ConfigError(ValueError):
    """The configuration file is invalid."""


def validate_api_key_metadata(name: str, description: str) -> None:
    for label, value, limit in (("name", name, 128), ("description", description, 512)):
        if (
            not isinstance(value, str) or len(value) > limit
            or any(unicodedata.category(char).startswith("C") for char in value)
        ):
            raise ConfigError(f"API key {label} must be at most {limit} printable characters")


def _port(value: Any, what: str, *, allow_zero: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 if allow_zero else 1) <= value <= 65535:
        raise ConfigError(f"{what} must be a port number")
    return value


def _section(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key, {})
    if not isinstance(value, dict):
        raise ConfigError(f"'{key}' must be a mapping")
    return value


@dataclass
class ConsoleSettings:
    bind: str = "127.0.0.1"
    port: int = 8443
    username: str = "admin"
    password: str = field(default="", repr=False)
    profile: str = "ecdsa-secp256r1"


def _console_profile(value: Any) -> str:
    try:
        return get_profile(str(value)).id
    except ValueError as exc:
        raise ConfigError(f"console profile: {exc}") from exc


@dataclass
class CADownloadSettings:
    bind: str = "127.0.0.1"
    port: int = 8880


@dataclass
class ServiceSpec:
    name: str
    type: str
    port: int
    profile: str
    tls_version: str = ""
    bind: str = "0.0.0.0"
    enabled: bool = True
    options: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_name(self.name)
        if self.type in {"tcp-in", "tcp-out"}:
            raise ConfigError(
                f"Service {self.name!r}: {self.type} was removed; remove it from the configuration "
                "or replace it with tcp-echo"
            )
        if self.type not in SERVICE_TYPES:
            raise ConfigError(f"Service {self.name!r}: unknown type {self.type!r} (known: {', '.join(SERVICE_TYPES)})")
        _port(self.port, f"Service {self.name!r} port")
        try:
            profile = get_profile(self.profile)
            self.profile = profile.id
            self.tls_version = profile.validate_tls_version(str(self.tls_version or profile.default_tls_version))
        except ValueError as exc:
            raise ConfigError(f"Service {self.name!r}: {exc}") from exc
        if not isinstance(self.options, dict):
            raise ConfigError(f"Service {self.name!r}: options must be a mapping")
        try:
            REGISTRY[self.type].validate_options(self.options)
        except ValueError as exc:
            raise ConfigError(f"Service {self.name!r}: {exc}") from exc

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name, "type": self.type, "port": self.port, "profile": self.profile,
            "tls_version": self.tls_version, "bind": self.bind, "enabled": self.enabled,
        }
        if self.options:
            result["options"] = dict(self.options)
        return result


def default_server_names() -> list[str]:
    names = ["localhost", "127.0.0.1", "::1"]
    hostname = socket.gethostname()
    if hostname and hostname.lower() not in names:
        names.append(hostname)
    return names


def default_service_name(service_type: str, profile: str, mode: str = "generic") -> str:
    prefix = {"tcp-echo": "echo", "http": "http", "mqtt": f"mqtt-{mode}"}[service_type]
    return f"{prefix}-{get_profile(profile).id}"


def default_services() -> list[ServiceSpec]:
    offsets = (
        ("rsa-2048", 2), ("rsa-3072", 3), ("rsa-4096", 4),
        ("ecdsa-secp256r1", 12), ("ecdsa-secp384r1", 13), ("ecdsa-secp521r1", 15),
        ("ecdsa-secp256k1", 22), ("eddsa-ed25519", 31),
        ("ml-dsa-44", 44), ("ml-dsa-65", 65), ("ml-dsa-87", 87),
    )
    services = (
        ("tcp-echo", "", 9000), ("http", "", 9100),
        ("mqtt", "generic", 9200), ("mqtt", "aws", 9300), ("mqtt", "azure", 9400),
    )
    return [
        ServiceSpec(
            name=default_service_name(kind, profile, mode),
            type=kind, port=base + offset, profile=profile,
            options={"mode": mode} if mode else {},
        )
        for kind, mode, base in services
        for profile, offset in offsets
    ]


@dataclass
class Settings:
    data_dir: Path = Path("data")
    server_names: list[str] = field(default_factory=default_server_names)
    console: ConsoleSettings = field(default_factory=ConsoleSettings)
    ca_download: CADownloadSettings = field(default_factory=CADownloadSettings)
    services: list[ServiceSpec] = field(default_factory=list)
    api_keys: list[dict[str, str]] = field(default_factory=list, repr=False)
    _extra: dict[str, Any] = field(default_factory=dict, repr=False)
    _file_digest: bytes | None = field(default=None, repr=False)

    def validate(self) -> None:
        if not isinstance(self.console.password, str):
            raise ConfigError("console password must be a string")
        identifiers: set[str] = set()
        secrets_seen: set[str] = set()
        for key in self.api_keys:
            if isinstance(key, dict) and "secret" not in key:
                raise ConfigError("API key entry lacks its plaintext secret; remove it and create a new key")
            if (
                not isinstance(key, dict) or not {"id", "secret", "created"} <= set(key)
                or not set(key) <= {"id", "digest", "created", "name", "description", "secret"}
                or not isinstance(key["id"], str) or not re.fullmatch(r"[0-9a-f]{32}", key["id"])
                or not isinstance(key["created"], str) or not key["created"]
                or len(key["created"]) > 64
                or not isinstance(key["secret"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", key["secret"])
                or key["id"] in identifiers or key["secret"] in secrets_seen
            ):
                raise ConfigError("Invalid or duplicate API key entry")
            if "digest" in key:
                if (
                    not isinstance(key["digest"], str)
                    or not re.fullmatch(r"[0-9a-f]{64}", key["digest"])
                    or hashlib.sha256(key["secret"].encode("ascii")).hexdigest() != key["digest"]
                ):
                    raise ConfigError("Invalid API key secret or digest mismatch")
            validate_api_key_metadata(key.get("name", ""), key.get("description", ""))
            identifiers.add(key["id"])
            secrets_seen.add(key["secret"])
        if not self.server_names or not all(isinstance(n, str) and n for n in self.server_names):
            raise ConfigError("server_names must be a non-empty list of names or IP addresses")
        names: set[str] = set()
        ports = {"console": self.console.port, "ca_download": self.ca_download.port}
        used = {port: label for label, port in ports.items()}
        if len(used) != len(ports):
            raise ConfigError("console and ca_download must use different ports")
        for spec in self.services:
            if spec.name in names:
                raise ConfigError(f"Duplicate service name {spec.name!r}")
            names.add(spec.name)
            if spec.port in used:
                raise ConfigError(f"Port {spec.port} of service {spec.name!r} is already used by {used[spec.port]}")
            used[spec.port] = spec.name

    def to_dict(self) -> dict[str, Any]:
        data = deepcopy(self._extra)
        console_extra = data.get("console", {}).copy()
        console_extra.pop("password_hash", None)
        data.update({
            "data_dir": self.data_dir.as_posix(),
            "server_names": list(self.server_names),
            "console": {**console_extra,
                "bind": self.console.bind, "port": self.console.port,
                "username": self.console.username, "password": self.console.password,
                "profile": self.console.profile,
            },
            "ca_download": {**data.get("ca_download", {}), "bind": self.ca_download.bind, "port": self.ca_download.port},
            "services": [spec.to_dict() for spec in self.services],
            "api_keys": deepcopy(self.api_keys),
        })
        return data

    @classmethod
    def from_dict(cls, data: Any) -> "Settings":
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ConfigError("The configuration must be a mapping")
        defaults = cls()
        console = _section(data, "console")
        if "password_hash" in console and not console.get("password"):
            raise ConfigError(
                "console.password_hash cannot be recovered; stop the platform, replace it with "
                "console.password containing a new plaintext password, then restart"
            )
        download = _section(data, "ca_download")
        services = data.get("services") or []
        if not isinstance(services, list):
            raise ConfigError("'services' must be a list")
        api_keys = data.get("api_keys", [])
        if not isinstance(api_keys, list):
            raise ConfigError("'api_keys' must be a list")
        try:
            specs = [ServiceSpec(**item) for item in services]
        except TypeError as exc:
            raise ConfigError(f"Invalid service entry: {exc}") from exc
        settings = cls(
            data_dir=Path(str(data.get("data_dir", defaults.data_dir))),
            server_names=[str(n) for n in data.get("server_names", defaults.server_names)],
            console=ConsoleSettings(
                bind=str(console.get("bind", "127.0.0.1")),
                port=_port(console.get("port", 8443), "console port"),
                username=str(console.get("username", "admin")),
                password=console.get("password", ""),
                profile=_console_profile(console.get("profile", "ecdsa-secp256r1")),
            ),
            ca_download=CADownloadSettings(
                bind=str(download.get("bind", "127.0.0.1")),
                port=_port(download.get("port", 8880), "ca_download port"),
            ),
            services=specs,
            api_keys=deepcopy(api_keys),
            _extra=deepcopy(data),
        )
        settings.validate()
        return settings


def load_settings(path: Path) -> Settings:
    """Load settings; a relative ``data_dir`` is resolved against the file's directory."""
    try:
        raw = path.read_bytes()
        data = yaml.safe_load(raw.decode("utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    settings = Settings.from_dict(data)
    settings._file_digest = hashlib.sha256(raw).digest()
    if not settings.data_dir.is_absolute():
        settings.data_dir = (path.resolve().parent / settings.data_dir)
    return settings


@contextmanager
def _config_lock(path: Path):
    lock_path = path.with_name(path.name + ".lock")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            if os.name == "nt":
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def save_settings(path: Path, settings: Settings) -> None:
    """Write settings atomically, so an interrupted write cannot corrupt the file."""
    with _config_lock(path):
        _save_settings_locked(path, settings)


def _save_settings_locked(path: Path, settings: Settings) -> None:
    settings.validate()
    current = hashlib.sha256(path.read_bytes()).digest() if path.exists() else None
    if current != settings._file_digest:
        raise ConfigError("Configuration changed externally; reload before saving")
    data = settings.to_dict()
    resolved = path.resolve().parent
    try:
        data["data_dir"] = settings.data_dir.relative_to(resolved).as_posix()
    except ValueError:
        data["data_dir"] = settings.data_dir.as_posix()
    temporary = path.with_name(path.name + "." + secrets.token_hex(16) + ".tmp")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        content = (HEADER + yaml.safe_dump(data, sort_keys=False)).encode("utf-8")
        with os.fdopen(fd, "wb") as output:
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        for attempt in range(10):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if os.name != "nt" or attempt == 9:
                    raise
                time.sleep(0.05)
        settings._file_digest = hashlib.sha256(content).digest()
    finally:
        temporary.unlink(missing_ok=True)


def load_or_create_settings(path: Path) -> tuple[Settings, str | None]:
    """Load settings, creating the file with a new admin password on first start.

    Returns the generated password (shown once) or None when the file existed.
    """
    if path.exists():
        settings = load_settings(path)
        if not settings.console.password:
            password = generate_password()
            settings.console.password = password
            save_settings(path, settings)
            return settings, password
        return settings, None
    settings = Settings()
    settings.services = default_services()
    settings.data_dir = path.resolve().parent / settings.data_dir
    password = generate_password()
    settings.console.password = password
    save_settings(path, settings)
    return settings, password
