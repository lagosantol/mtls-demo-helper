# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Platform settings stored in an editable YAML file."""

from __future__ import annotations

import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from mtls_demo_helper.config.passwords import generate_password, hash_password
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
    password_hash: str = ""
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


def default_services() -> list[ServiceSpec]:
    return [
        ServiceSpec(name="echo-rsa-2048", type="tcp-echo", port=9001, profile="rsa-2048"),
        ServiceSpec(name="echo-ecdsa-secp256r1", type="tcp-echo", port=9002, profile="ecdsa-secp256r1"),
        ServiceSpec(name="echo-ml-dsa-87", type="tcp-echo", port=9003, profile="ml-dsa-87"),
        ServiceSpec(name="echo-rsa-4096", type="tcp-echo", port=9004, profile="rsa-4096"),
        ServiceSpec(name="echo-ecdsa-secp384r1", type="tcp-echo", port=9005, profile="ecdsa-secp384r1"),
        ServiceSpec(name="echo-eddsa-ed25519", type="tcp-echo", port=9006, profile="eddsa-ed25519"),
    ]


@dataclass
class Settings:
    data_dir: Path = Path("data")
    server_names: list[str] = field(default_factory=default_server_names)
    console: ConsoleSettings = field(default_factory=ConsoleSettings)
    ca_download: CADownloadSettings = field(default_factory=CADownloadSettings)
    services: list[ServiceSpec] = field(default_factory=list)

    def validate(self) -> None:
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
        return {
            "data_dir": self.data_dir.as_posix(),
            "server_names": list(self.server_names),
            "console": {
                "bind": self.console.bind, "port": self.console.port,
                "username": self.console.username, "password_hash": self.console.password_hash,
                "profile": self.console.profile,
            },
            "ca_download": {"bind": self.ca_download.bind, "port": self.ca_download.port},
            "services": [spec.to_dict() for spec in self.services],
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Settings":
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise ConfigError("The configuration must be a mapping")
        defaults = cls()
        console = _section(data, "console")
        download = _section(data, "ca_download")
        services = data.get("services") or []
        if not isinstance(services, list):
            raise ConfigError("'services' must be a list")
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
                password_hash=str(console.get("password_hash", "")),
                profile=_console_profile(console.get("profile", "ecdsa-secp256r1")),
            ),
            ca_download=CADownloadSettings(
                bind=str(download.get("bind", "127.0.0.1")),
                port=_port(download.get("port", 8880), "ca_download port"),
            ),
            services=specs,
        )
        settings.validate()
        return settings


def load_settings(path: Path) -> Settings:
    """Load settings; a relative ``data_dir`` is resolved against the file's directory."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    settings = Settings.from_dict(data)
    if not settings.data_dir.is_absolute():
        settings.data_dir = (path.resolve().parent / settings.data_dir)
    return settings


def save_settings(path: Path, settings: Settings) -> None:
    """Write settings atomically, so an interrupted write cannot corrupt the file."""
    settings.validate()
    data = settings.to_dict()
    resolved = path.resolve().parent
    try:
        data["data_dir"] = settings.data_dir.relative_to(resolved).as_posix()
    except ValueError:
        data["data_dir"] = settings.data_dir.as_posix()
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(HEADER + yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    try:
        temporary.chmod(0o600)
    except OSError:
        pass
    os.replace(temporary, path)


def load_or_create_settings(path: Path) -> tuple[Settings, str | None]:
    """Load settings, creating the file with a new admin password on first start.

    Returns the generated password (shown once) or None when the file existed.
    """
    if path.exists():
        settings = load_settings(path)
        if not settings.console.password_hash:
            password = generate_password()
            settings.console.password_hash = hash_password(password)
            save_settings(path, settings)
            return settings, password
        return settings, None
    settings = Settings()
    settings.services = default_services()
    settings.data_dir = path.resolve().parent / settings.data_dir
    password = generate_password()
    settings.console.password_hash = hash_password(password)
    save_settings(path, settings)
    return settings, password
