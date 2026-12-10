# Copyright 2026 Avnet, Inc.
# SPDX-License-Identifier: Apache-2.0
"""The demo platform: configuration, PKI and service manager wired together."""

from __future__ import annotations

import logging
from pathlib import Path

from cryptography.hazmat.primitives import hashes

from mtls_demo_helper.config.settings import ServiceSpec, load_or_create_settings, save_settings
from mtls_demo_helper.pki.store import PKIStore
from mtls_demo_helper.profiles import PROFILES
from mtls_demo_helper.services.manager import ServiceManager

LOGGER = logging.getLogger(__name__)


class DemoPlatform:
    def __init__(self, config_path: Path) -> None:
        self.config_path = Path(config_path)
        self.settings, self.generated_password = load_or_create_settings(self.config_path)
        self.store = PKIStore(self.settings.data_dir)
        self.manager = ServiceManager(self.store, self.settings.server_names)

    def ca_fingerprints(self) -> dict[str, str]:
        return {
            profile.id: self.store.server_ca(profile).certificate.fingerprint(hashes.SHA256()).hex(":").upper()
            for profile in PROFILES.values()
        }

    def start_enabled_services(self) -> dict[str, str]:
        """Start every enabled service; return the failures by service name."""
        failures: dict[str, str] = {}
        for spec in self.settings.services:
            if spec.enabled:
                try:
                    self.manager.start(spec)
                except (RuntimeError, TimeoutError, OSError, ValueError) as exc:
                    LOGGER.error("Service %s failed to start: %s", spec.name, exc)
                    failures[spec.name] = str(exc)
        return failures

    def add_service(self, spec: ServiceSpec, *, start: bool = True) -> None:
        self.settings.services.append(spec)
        try:
            self.settings.validate()
        except ValueError:
            self.settings.services.remove(spec)
            raise
        save_settings(self.config_path, self.settings)
        if start and spec.enabled:
            self.manager.start(spec)

    def remove_service(self, name: str) -> None:
        spec = self._spec(name)
        try:
            self.manager.stop(name)
        except KeyError:
            pass
        self.settings.services.remove(spec)
        save_settings(self.config_path, self.settings)

    def _spec(self, name: str) -> ServiceSpec:
        for spec in self.settings.services:
            if spec.name == name:
                return spec
        raise KeyError(f"Unknown service {name!r}")

    def start_service(self, name: str) -> None:
        self.manager.start(self._spec(name))

    def stop_service(self, name: str) -> None:
        self._spec(name)
        self.manager.stop(name)

    def shutdown(self) -> None:
        self.manager.stop_all()
